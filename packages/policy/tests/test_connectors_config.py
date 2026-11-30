"""FT-061: the ``connectors`` domain. Version 1 is today's instances byte for byte; each
guardrail refuses with its reason code (references only, never values); a new instance, a
new base URL or a provider switch is ``wider`` and needs the owner approval in the gate,
switching an instance off does not.
"""

from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path

import pytest

from vibesoar_contracts.config import (
    ConfigDomainId,
    ConfigGateCheckName,
    ConfigGateRefusal,
    ConfigVersionStatus,
    ImpactArea,
    ImpactDirection,
)
from vibesoar_contracts.enums import Capability, Role, Step
from vibesoar_policy.config.connectors import guardrails, impact, suite
from vibesoar_policy.config.connectors.active import active_connectors, use_connectors
from vibesoar_policy.config.connectors.compiled import CompiledConnectors, Endpoint, Instance
from vibesoar_policy.config.connectors.compiler import (
    baseline_documents,
    compile_baseline,
    compile_connectors,
    load_compiled,
)
from vibesoar_policy.config.connectors.spec import ConnectorsSpec
from vibesoar_policy.config.connectors.vocabulary import looks_like_a_value
from vibesoar_policy.config.domains import diff_report, spec_for, specs
from vibesoar_policy.config.gate import (
    ConfigVersionFacts,
    ImpactFacts,
    PromoteConfirmation,
    SuiteRunFacts,
    config_promotion_allowed,
    owner_approval_needed,
)
from vibesoar_policy.config.refusals import ConfigRefusedError, DomainGuardrail, RefusalReason
from vibesoar_policy.model import Actor

SINGLE_POLICY_SOURCE = True
ROOT = Path(__file__).resolve().parents[3]
GOLDEN = Path(__file__).parent / "golden" / "connectors-2026-11.json"
CONTENT = ROOT / "config" / "connectors"
R = RefusalReason
G = DomainGuardrail
NOW = datetime(2026, 11, 13, 9, 0, tzinfo=UTC)
CONTENT_IDS = {
    "active-directory",
    "anyrun",
    "citrix",
    "databricks-lakehouse",
    "defender-endpoint",
    "defender-office",
    "defender-xdr",
    "dlp-gateway",
    "entra-id",
    "entra-id-protection",
    "exabeam",
    "fortianalyzer",
    "fortigate",
    "fortinac",
    "report-phishing",
    "sentinel",
    "servicenow-cmdb",
    "tenable",
    "threat-intel",
}

INSTANCE = """\
schemaVersion: 1
instances:
  defender-endpoint:
    endpoint: {{ {endpoint} }}
    tenant: prod
    secrets: {{ api-token: {reference} }}
{extra}"""
PROVIDERS = baseline_documents()["providers"].decode()


def instances(
    *,
    endpoint: str = "deployment: mock-world",
    reference: str = "defender-endpoint/api-token",
    extra: str = "",
) -> str:
    return INSTANCE.format(endpoint=endpoint, reference=reference, extra=extra)


def one_instance_providers() -> str:
    """Every step ``builtin`` but detection's, which ``defender-endpoint`` provides."""
    lines = ["schemaVersion: 1", "capabilities:"]
    for capability in Capability:
        detect = "defender-endpoint" if capability is Capability.DETECTION else "builtin"
        lines.append(
            f"  {capability.value}: {{ detect: {detect}, investigate: builtin, act: builtin }}"
        )
    return "\n".join(lines) + "\n"


def refusals_of(**docs: str) -> set[tuple[str, R, str | None]]:
    files = baseline_documents()
    for name, body in docs.items():
        files[name] = body.encode()
    with pytest.raises(ConfigRefusedError) as error:
        compile_connectors(files)
    return {(r.path, r.reason, r.guardrail_id) for r in error.value.refusals}


def compiled_with(**docs: str) -> CompiledConnectors:
    files = baseline_documents()
    for name, body in docs.items():
        files[name] = body.encode()
    return compile_connectors(files)


def test_the_baseline_is_the_golden_snapshot_byte_for_byte() -> None:
    assert compile_baseline().to_json() == GOLDEN.read_text(encoding="utf-8")


def test_the_golden_snapshot_loads_back_and_hashes_the_same() -> None:
    loaded = load_compiled(GOLDEN.read_text(encoding="utf-8"))
    assert loaded == compile_baseline()
    assert loaded.sha256() == compile_baseline().sha256()


def test_version_1_is_one_mock_world_instance_per_content_connector() -> None:
    baseline = compile_baseline()
    assert set(baseline.instances) == CONTENT_IDS
    for cid, instance in baseline.instances.items():
        assert instance.endpoint == Endpoint(deployment="mock-world"), cid
        assert instance.tenant == "prod"
        assert dict(instance.secret_refs) == {"api-token": f"{cid}/api-token"}
        assert instance.enabled
        assert not instance.attributes
        assert (instance.oauth is not None) is (cid in {"databricks-lakehouse", "exabeam"})


def test_the_demo_content_is_the_shipped_baseline_byte_for_byte() -> None:
    for name, data in baseline_documents().items():
        assert (CONTENT / f"{name}.yaml").read_bytes() == data, name


def test_the_demo_suite_passes_on_the_baseline() -> None:
    spec = spec_for(ConfigDomainId.CONNECTORS)
    files = {p.stem: p.read_bytes() for p in (CONTENT / "tests").glob("*.yaml")}
    result = spec.run_suites(compile_baseline(), spec.load_suites(files))
    assert result.passed, result.failures
    assert result.cases_total >= 20


def test_the_registry_has_the_connectors_spec() -> None:
    assert [s.domain for s in specs()] == list(ConfigDomainId)
    spec = spec_for(ConfigDomainId.CONNECTORS)
    assert isinstance(spec, ConnectorsSpec)
    assert spec.people_impact is False
    assert spec.shadow is not None
    assert spec.guardrails(spec.baseline()).passed


def test_a_credential_has_no_field_to_go_in() -> None:
    found = refusals_of(instances=instances(extra="    password: hunter2-example\n"))
    assert ("instances.defender-endpoint.password", R.UNKNOWN_KEY, "G1") in found


def test_an_endpoint_is_a_deployment_endpoint_or_a_url_never_both() -> None:
    both = "deployment: mock-world, url: https://api.example"
    assert any(r == R.INVALID_VALUE for _, r, _ in refusals_of(instances=instances(endpoint=both)))
    unknown = "deployment: elsewhere"
    assert any(
        r == R.UNKNOWN_VALUE or r == R.INVALID_VALUE
        for _, r, _ in refusals_of(instances=instances(endpoint=unknown))
    )


def test_a_missing_step_is_refused_not_read_as_builtin() -> None:
    broken = PROVIDERS.replace(
        "ueba: { detect: builtin, investigate: builtin, act: builtin }",
        "ueba: { detect: builtin, act: builtin }",
    )
    assert ("providers.capabilities.ueba.investigate", R.MISSING_KEY, "G1") in refusals_of(
        providers=broken
    )


def test_a_pipeline_key_is_refused_with_g17() -> None:
    found = refusals_of(instances=instances(extra="config.promote: true\n"))
    assert any(reason is R.PIPELINE_RIGHTS_IN_CODE for _, reason, _ in found)


VALUES = (
    "Bearer abcdefabcdefabcdef",
    "eyJhbGciOiJIUzI1NiJ9.e30.x",
    "s3cr3tp4ssw0rd1234",
    "QUJDREVGR0hJSktMTU5PUFFSU1RVVldY",
    "a" * 30,
    "token=abcdef",
    "-----BEGIN PRIVATE KEY-----",
)


@pytest.mark.parametrize("value", VALUES)
def test_con1_a_value_where_a_reference_stands_is_refused(value: str) -> None:
    found = refusals_of(instances=instances(reference=f'"{value}"'))
    assert (
        "instances.defender-endpoint.secrets.api-token",
        R.SECRET_VALUE_IN_CONTENT,
        "CON1",
    ) in found


@pytest.mark.parametrize(
    "reference", ["api-token", "Defender/API-Token", "defender endpoint/api-token", "a//b", "a/b/"]
)
def test_con1_a_reference_outside_the_providers_grammar_is_refused(reference: str) -> None:
    found = refusals_of(instances=instances(reference=f'"{reference}"'))
    assert (
        "instances.defender-endpoint.secrets.api-token",
        R.SECRET_REFERENCE_INVALID,
        "CON1",
    ) in found


@pytest.mark.parametrize(
    "reference",
    [
        "cyberark/api-token",
        "entra-pim/api-token",
        "portal/api-token",
        "fortigate/api-token",
        "mock-world/scenario-token",
        "mock-world/admin-token",
        "audit/checkpoint-hmac-key",
        "knots/defender-endpoint/cyberark",
        "mock-world/defender-endpoint/api-token",
    ],
)
def test_con1_a_reference_to_another_connectors_secret_is_refused(reference: str) -> None:
    """FT-090, FT-R4: an instance never borrows another connector's secret (the PAM token
    sent as Defender's bearer token) or one of KNOTS' own."""
    found = refusals_of(instances=instances(reference=f'"{reference}"'))
    assert (
        "instances.defender-endpoint.secrets.api-token",
        R.SECRET_REFERENCE_NOT_OWN,
        "CON1",
    ) in found


def test_con1_another_instance_of_the_version_is_never_named() -> None:
    documents = baseline_documents()
    text = documents["instances"].decode()
    own = "secrets: { api-token: fortigate/api-token }"
    assert own in text
    documents["instances"] = text.replace(
        own, "secrets: { api-token: knots/fortigate/tenable }", 1
    ).encode()
    with pytest.raises(ConfigRefusedError) as error:
        compile_connectors(documents)
    assert {(r.path, r.reason) for r in error.value.refusals} == {
        ("instances.fortigate.secrets.api-token", R.SECRET_REFERENCE_NOT_OWN)
    }


@pytest.mark.parametrize(
    "reference",
    [
        "defender-endpoint/api-token",
        "defender-endpoint/rotated",
        "knots/defender-endpoint/api-token-2026",
        "knots/prod/defender-endpoint/api-token",
    ],
)
def test_con1_a_reference_of_its_own_connector_compiles(reference: str) -> None:
    compiled = compiled_with(
        instances=instances(reference=reference), providers=one_instance_providers()
    )
    found = compiled.instance("defender-endpoint")
    assert found is not None
    assert dict(found.secret_refs) == {"api-token": reference}


def test_con1_names_stay_names() -> None:
    for name in (
        "defender-endpoint/api-token",
        "knots/prod/fortigate/api-token",
        "3f2a1b4c-5d6e-4f70-8a9b-0c1d2e3f4a5b",
        "sp-knots-hunter",
        "all-apis",
    ):
        assert not looks_like_a_value(name), name


def test_con1_an_attribute_named_or_holding_a_credential_is_refused() -> None:
    found = refusals_of(instances=instances(extra="    attributes: { apiKey: abc }\n"))
    assert (
        "instances.defender-endpoint.attributes.apiKey",
        R.SECRET_VALUE_IN_CONTENT,
        "CON1",
    ) in found
    found = refusals_of(
        instances=instances(extra='    attributes: { region: "Bearer abcdefabcdef12" }\n')
    )
    assert (
        "instances.defender-endpoint.attributes.region",
        R.SECRET_VALUE_IN_CONTENT,
        "CON1",
    ) in found


def test_con1_the_tenant_attribute_is_set_by_code() -> None:
    found = refusals_of(instances=instances(extra="    attributes: { tenant: other }\n"))
    assert ("instances.defender-endpoint.attributes.tenant", R.FIXED_IN_CODE, "CON1") in found


def test_con1_a_client_id_that_looks_like_a_secret_is_refused() -> None:
    extra = "    oauth: { tokenPath: /oauth/token, clientId: Zm9vYmFyYmF6cXV4cXV1eHF1dXg }\n"
    found = refusals_of(instances=instances(extra=extra))
    assert (
        "instances.defender-endpoint.oauth.clientId",
        R.SECRET_VALUE_IN_CONTENT,
        "CON1",
    ) in found


def test_con2_a_literal_url_is_https() -> None:
    found = refusals_of(instances=instances(endpoint="url: http://api.defender.example"))
    assert ("instances.defender-endpoint.endpoint.url", R.ENDPOINT_NOT_HTTPS, "CON2") in found


@pytest.mark.parametrize(
    "url",
    [
        "https://user:pass@api.defender.example",
        "https://api.defender.example/?key=1",
        "https://api.defender.example/#x",
        "https://api.defender.example/a/../b",
        "https://api.defender.example/%2e%2e",
        "https://API.defender.example",
        "https://api.defender.example:99999",
    ],
)
def test_con2_credentials_queries_fragments_and_escapes_are_refused(url: str) -> None:
    found = refusals_of(instances=instances(endpoint=f'url: "{url}"'))
    assert ("instances.defender-endpoint.endpoint.url", R.ENDPOINT_INVALID, "CON2") in found


def test_con2_a_token_url_is_https_and_a_token_path_plain() -> None:
    extra = "    oauth: { tokenUrl: http://login.example/token, clientId: knots-reader }\n"
    found = refusals_of(instances=instances(extra=extra))
    assert ("instances.defender-endpoint.oauth.tokenUrl", R.ENDPOINT_NOT_HTTPS, "CON2") in found
    extra = "    oauth: { tokenPath: /a/../token, clientId: knots-reader }\n"
    found = refusals_of(instances=instances(extra=extra))
    assert ("instances.defender-endpoint.oauth.tokenPath", R.ENDPOINT_INVALID, "CON2") in found


def test_con2_an_https_url_compiles() -> None:
    compiled = compiled_with(
        instances=instances(endpoint="url: https://api.defender.example/v1/"),
        providers=one_instance_providers(),
    )
    found = compiled.instance("defender-endpoint")
    assert found is not None
    assert found.endpoint.url == "https://api.defender.example/v1"


@pytest.mark.parametrize("code", ["cyberark", "entra-pim", "portal"])
def test_con3_a_code_connector_has_no_instance(code: str) -> None:
    body = instances() + (
        f"  {code}:\n    endpoint: {{ deployment: mock-world }}\n    tenant: prod\n"
        f"    secrets: {{ api-token: {code}/api-token }}\n"
    )
    assert (f"instances.{code}", R.CODE_CONNECTOR_INSTANCE, "CON3") in refusals_of(instances=body)


def test_con4_a_provider_needs_an_enabled_instance() -> None:
    """The baseline providers name anyrun, among others, for the sandbox."""
    off = instances(extra="    enabled: false\n")
    found = refusals_of(instances=off, providers=one_instance_providers())
    assert (
        "providers.capabilities.detection.detect",
        R.STEP_PROVIDER_WITHOUT_INSTANCE,
        "CON4",
    ) in found
    found = refusals_of(instances=instances())
    assert (
        "providers.capabilities.sandbox.investigate",
        R.STEP_PROVIDER_WITHOUT_INSTANCE,
        "CON4",
    ) in found


def test_con4_every_capability_names_its_steps() -> None:
    baseline = compile_baseline()
    without = replace(
        baseline,
        providers={c: m for c, m in baseline.providers.items() if c is not Capability.UEBA},
    )
    found = {(r.path, r.reason) for r in guardrails.check_compiled(without)}
    assert ("providers.capabilities.ueba.detect", R.STEP_PROVIDER_MISSING) in found


def _providers_with(old: str, new: str) -> str:
    assert old in PROVIDERS
    return PROVIDERS.replace(old, new)


def test_con4_builtin_and_a_product_side_by_side_on_uebas_detect() -> None:
    """FT-022: ``builtin+exabeam`` compiles on UEBA's ``detect`` step."""
    both = compiled_with(
        providers=_providers_with("ueba: { detect: builtin,", "ueba: { detect: builtin+exabeam,")
    )
    assert both.provider_for(Capability.UEBA, Step.DETECT) == "builtin+exabeam"


def test_con4_a_combined_provider_needs_the_products_enabled_instance() -> None:
    found = refusals_of(
        providers=_providers_with("ueba: { detect: builtin,", "ueba: { detect: builtin+sentinel-x,")
    )
    assert found == {
        ("providers.capabilities.ueba.detect", R.STEP_PROVIDER_WITHOUT_INSTANCE, "CON4")
    }
    off = (
        baseline_documents()["instances"]
        .decode()
        .replace(
            "  exabeam:\n    endpoint: { deployment: mock-world }\n",
            "  exabeam:\n    enabled: false\n    endpoint: { deployment: mock-world }\n",
        )
    )
    found = refusals_of(
        instances=off,
        providers=_providers_with("ueba: { detect: builtin,", "ueba: { detect: builtin+exabeam,"),
    )
    assert found == {
        ("providers.capabilities.ueba.detect", R.STEP_PROVIDER_WITHOUT_INSTANCE, "CON4")
    }


@pytest.mark.parametrize(
    ("old", "new", "path"),
    [
        (
            "identity: { detect: entra-id,",
            "identity: { detect: builtin+entra-id,",
            "providers.capabilities.identity.detect",
        ),
        (
            "ueba: { detect: builtin, investigate: builtin,",
            "ueba: { detect: builtin, investigate: builtin+exabeam,",
            "providers.capabilities.ueba.investigate",
        ),
    ],
    ids=["identity-detect", "ueba-investigate"],
)
def test_con4_a_combined_provider_only_where_two_sources_are_shown(
    old: str, new: str, path: str
) -> None:
    found = refusals_of(providers=_providers_with(old, new))
    assert found == {(path, R.STEP_PROVIDER_NOT_COMBINABLE, "CON4")}


@pytest.mark.parametrize("provider", ["exabeam+builtin", "builtin+exabeam+builtin", "builtin+"])
def test_a_combination_is_builtin_and_one_connector_in_that_order(provider: str) -> None:
    found = refusals_of(
        providers=_providers_with("ueba: { detect: builtin,", f"ueba: {{ detect: {provider},")
    )
    assert {(p, r) for p, r, _ in found} == {
        ("providers.capabilities.ueba.detect", R.INVALID_VALUE)
    }


def test_load_refuses_a_stored_value_that_breaks_a_guardrail() -> None:
    stored = (
        compile_baseline()
        .to_json()
        .replace('"defender-endpoint/api-token"', '"Bearer abcdefabcdef123456"')
    )
    with pytest.raises(ConfigRefusedError) as error:
        load_compiled(stored)
    assert {r.reason for r in error.value.refusals} == {R.SECRET_VALUE_IN_CONTENT}


def test_a_refusal_never_carries_the_value() -> None:
    planted = "s3cr3tp4ssw0rd1234example"
    with pytest.raises(ConfigRefusedError) as error:
        compile_connectors(
            {**baseline_documents(), "instances": instances(reference=planted).encode()}
        )
    assert planted not in str(error.value)
    assert all(planted not in r.to_failure().model_dump_json() for r in error.value.refusals)


def _suite(body: str) -> suite.ConnectorsSuite:
    return suite.load_suites({"s": body.encode()})[0]


def test_a_case_pins_an_endpoint_and_a_provider() -> None:
    cases = _suite(
        "suite: s\nwhy: test\ncases:\n"
        "  - { id: a, instance: defender-endpoint, endpoint: deployment:mock-world }\n"
        "  - { id: b, capability: detection, step: detect, provider: defender-endpoint }\n"
    )
    assert suite.run_suites(compile_baseline(), [cases]).passed
    moved = compiled_with(
        instances=instances(endpoint="url: https://api.defender.example"),
        providers=one_instance_providers(),
    )
    switched = replace(
        moved,
        providers={
            **moved.providers,
            Capability.DETECTION: {
                Step.DETECT: "builtin",
                Step.INVESTIGATE: "builtin",
                Step.ACT: "builtin",
            },
        },
    )
    result = suite.run_suites(switched, [cases])
    assert {(f.case_id, f.reason) for f in result.failures} == {
        ("a", suite.ENDPOINT_CHANGED),
        ("b", suite.PROVIDER_CHANGED),
    }


def test_a_case_of_two_kinds_is_refused() -> None:
    with pytest.raises(ConfigRefusedError):
        _suite(
            "suite: s\nwhy: t\ncases:\n  - { id: a, instance: fortigate, capability: detection }\n"
        )


def test_removed_and_changed_cases_are_listed() -> None:
    prod = _suite(
        "suite: s\nwhy: t\ncases:\n"
        "  - { id: a, instance: fortigate }\n  - { id: b, instance: tenable }\n"
    )
    candidate = _suite(
        "suite: s\nwhy: t\ncases:\n  - { id: a, instance: fortigate, tenant: other }\n"
    )
    found = suite.compare_suites([prod], [candidate])
    assert found.removed_case_ids == ("b",)
    assert found.changed_case_ids == ("a",)


def _moved(url: str = "https://api.defender.example") -> CompiledConnectors:
    baseline = compile_baseline()
    old = baseline.instances["defender-endpoint"]
    return replace(
        baseline,
        instances={
            **baseline.instances,
            "defender-endpoint": replace(old, endpoint=Endpoint(url=url)),
        },
    )


def _added() -> CompiledConnectors:
    baseline = compile_baseline()
    extra = Instance(
        connector_id="splunk-es",
        endpoint=Endpoint(url="https://splunk.example:8089"),
        tenant="prod",
        secret_refs={"api-token": "splunk-es/api-token"},
    )
    return replace(baseline, instances={**baseline.instances, "splunk-es": extra})


def _switched_off(cid: str = "tenable") -> CompiledConnectors:
    baseline = compile_baseline()
    return replace(
        baseline,
        instances={**baseline.instances, cid: replace(baseline.instances[cid], enabled=False)},
    )


def test_a_new_base_url_is_wider() -> None:
    lines = impact.structural_diff(compile_baseline(), _moved())
    assert [(line.area, line.path, line.before, line.after, line.direction) for line in lines] == [
        (
            ImpactArea.CONNECTOR_INSTANCE,
            "instances.defender-endpoint.endpoint",
            "deployment:mock-world",
            "api.defender.example",
            ImpactDirection.WIDER,
        )
    ]
    again = impact.structural_diff(_moved(), _moved("https://api.defender.example/v2"))
    assert [line.direction for line in again] == [ImpactDirection.WIDER]


def test_a_new_instance_is_wider_and_a_removed_one_narrower() -> None:
    added = impact.structural_diff(compile_baseline(), _added())
    assert [(line.path, line.before, line.after, line.direction) for line in added] == [
        ("instances.splunk-es", None, "splunk.example:8089", ImpactDirection.WIDER)
    ]
    removed = impact.structural_diff(_added(), compile_baseline())
    assert [line.direction for line in removed] == [ImpactDirection.NARROWER]


def test_a_remapped_reference_is_wider_and_shown_as_a_hash_only() -> None:
    baseline = compile_baseline()
    old = baseline.instances["fortigate"]
    remapped = replace(
        baseline,
        instances={
            **baseline.instances,
            "fortigate": replace(old, secret_refs={"api-token": "knots/fortigate/api-token-2026"}),
        },
    )
    (line,) = impact.structural_diff(baseline, remapped)
    assert line.path == "instances.fortigate.secrets.api-token"
    assert line.direction is ImpactDirection.WIDER
    assert line.before is not None
    assert line.before.startswith("ref:")
    assert "fortigate" not in (line.before or "") + (line.after or "")


def test_switching_off_is_narrower_and_a_provider_switch_wider() -> None:
    (off,) = impact.structural_diff(compile_baseline(), _switched_off())
    assert (off.path, off.direction) == ("instances.tenable.enabled", ImpactDirection.NARROWER)
    baseline = compile_baseline()
    ueba = replace(
        baseline,
        providers={
            **baseline.providers,
            Capability.UEBA: {
                Step.DETECT: "entra-id-protection",
                Step.INVESTIGATE: "builtin",
                Step.ACT: "builtin",
            },
        },
    )
    (line,) = impact.structural_diff(baseline, ueba)
    assert (line.area, line.path, line.before, line.after, line.direction) == (
        ImpactArea.STEP_PROVIDER,
        "providers.capabilities.ueba.detect",
        "builtin",
        "entra-id-protection",
        ImpactDirection.WIDER,
    )


def _gate_facts(after: CompiledConnectors) -> ConfigVersionFacts:
    spec = spec_for(ConfigDomainId.CONNECTORS)
    report = diff_report(
        spec,
        impact_id="00000000-0000-4000-8000-000000000061",
        version=2,
        against_version=1,
        before=compile_baseline(),
        after=after,
        now=NOW,
    )
    digest = after.sha256()
    return ConfigVersionFacts(
        domain=ConfigDomainId.CONNECTORS,
        version=2,
        commit_sha="b" * 40,
        compiled_sha256=digest,
        status=ConfigVersionStatus.IN_TEST,
        author_id="admin1",
        deployed_by="admin1",
        prod_version=1,
        suite_run=SuiteRunFacts(compiled_sha256=digest, guardrails_passed=True),
        impact=ImpactFacts(
            sha256=report.report_sha256,
            against_version=1,
            directory_synced_at=report.directory_synced_at,
            wider=report.wider,
            narrower=report.narrower,
        ),
        justification="Defender for Endpoint moves to the bank's own tenant (CISO office).",
        shadow_not_applicable=spec.shadow.reason if spec.shadow else None,
    )


def _promote(facts: ConfigVersionFacts) -> PromoteConfirmation:
    assert facts.impact is not None
    return PromoteConfirmation(
        commit_sha=facts.commit_sha,
        compiled_sha256=facts.compiled_sha256,
        impact_sha256=facts.impact.sha256,
        reviewed_shadow_evaluation_ids=frozenset(),
        justification="Promoted after review of the impact report by the second admin.",
    )


ADMIN2 = Actor(user_id="admin2", roles=frozenset({Role.PLATFORM_ADMIN}))


@pytest.mark.parametrize("change", [_moved, _added], ids=["new-base-url", "new-instance"])
def test_a_new_base_url_or_instance_needs_the_owner_approval(change: object) -> None:
    assert callable(change)
    after = change()
    assert isinstance(after, CompiledConnectors)
    facts = _gate_facts(after)
    assert owner_approval_needed(facts)
    gate = config_promotion_allowed(ADMIN2, facts, _promote(facts))
    assert not gate.allowed
    assert gate.refusal is ConfigGateRefusal.OWNER_APPROVAL_MISSING


def test_switching_an_instance_off_needs_no_owner_approval() -> None:
    facts = _gate_facts(_switched_off())
    assert not owner_approval_needed(facts)
    gate = config_promotion_allowed(ADMIN2, facts, _promote(facts))
    assert gate.allowed, gate.checks
    checks = {c.name: c for c in gate.checks}
    assert checks[ConfigGateCheckName.SHADOW].waived, "no shadow for a domain without one"


def test_the_author_never_promotes() -> None:
    facts = _gate_facts(_switched_off())
    admin1 = Actor(user_id="admin1", roles=frozenset({Role.PLATFORM_ADMIN}))
    assert config_promotion_allowed(admin1, facts, _promote(facts)).refusal is (
        ConfigGateRefusal.OWN_COMMIT
    )


def test_nothing_is_active_until_bound() -> None:
    assert active_connectors() is None
    spec = spec_for(ConfigDomainId.CONNECTORS)
    with spec.bind(compile_baseline()):
        assert active_connectors() is compile_baseline()
    assert active_connectors() is None
    with use_connectors(_moved()) as bound:
        assert bound.provider_for(Capability.DETECTION, Step.DETECT) == "defender-endpoint"
    assert G.CON1.value == "CON1"
