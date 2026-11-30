"""FT-031: playbooks run only with a complete configuration inside their guardrails.

No database: the dry run (``PlaybookEngine.plan``) reads the catalog only, and every refusal
is raised before the engine reads the ticket. The run-time gate, the started event and a
run keeping its configuration need the database: ``test_configuration_db.py``.
"""

import contextvars
from collections.abc import Mapping
from pathlib import Path
from uuid import uuid4

import pytest
from pydantic import JsonValue
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from vibesoar_connector_sdk import ConnectorRegistry
from vibesoar_connector_sdk.testing import FakeConnector
from vibesoar_connectors_mock import build_suite
from vibesoar_contracts.config import ConfigDomainId
from vibesoar_contracts.playbooks import (
    PlaybookConfigInForce,
    PlaybookDefinition,
    PlaybookPreview,
    PlaybookRefusalReason,
    PlaybookStart,
    StepKind,
)
from vibesoar_policy.config.response.active import use_response
from vibesoar_policy.config.response.compiled import CompiledResponse, PlaybookValues
from vibesoar_policy.config.response.compiler import compile_baseline
from vibesoar_policy.config.response.suite import load_suites, run_suites
from vibesoar_worker.actions import ActionService
from vibesoar_worker.config.core.context import activate
from vibesoar_worker.config.core.state import Availability, LoadedVersion, Snapshot
from vibesoar_worker.playbooks import (
    DbChildTaskWriter,
    OrchestrationConnector,
    PlaybookConfigError,
    PlaybookEngine,
    PlaybookLibrary,
    PlaybookLoadError,
    ResponseInForce,
    load_playbook,
    response_in_force,
)
from vibesoar_worker.playbooks.configuration import (
    ConfigRefusal,
    baseline_in_force,
    bounds_above_ceiling,
    resolve,
)
from vibesoar_worker.playbooks.context import TicketFacts, validate_inputs
from vibesoar_worker.playbooks.suite import canonical, compare_previews, run_preview_suites

R = PlaybookRefusalReason
ROOT = Path(__file__).resolve().parents[4]
LITERAL = Path(__file__).with_name("literal")
SUITE_DIR = ROOT / "config" / "response" / "tests"
TICKET = TicketFacts("SEC-INC-48213", "incident", "high", "confidential", "contained")
STARTER = "rkeller"
DEVICE = "device:laptop-zh-0412"
FURTHER: list[JsonValue] = [f"device:laptop-zh-04{n:02d}" for n in range(13, 19)]

INPUTS: dict[str, list[Mapping[str, JsonValue]]] = {
    "credential-stealer-response": [
        {"deviceId": DEVICE, "userId": "jmeier", "c2Ip": "203.0.113.47"},
        {"deviceId": DEVICE, "userId": "jmeier", "c2Ip": "203.0.113.47", "otherDevices": FURTHER},
        {
            "deviceId": DEVICE,
            "userId": "jmeier",
            "c2Ip": "203.0.113.47",
            "otherDevices": FURTHER[:2],
        },
    ],
    "phishing-purge": [
        {"sender": "billing@invoices.example", "messageIds": ["mail:msg-0001"]},
        {
            "sender": "billing@invoices.example",
            "messageIds": [f"mail:msg-{n:04d}" for n in range(60)],
            "clickedUsers": ["jmeier", "afischer"],
        },
    ],
    "ioc-block": [
        {"ipAddresses": ["203.0.113.47"]},
        {"ipAddresses": [f"198.51.100.{n}" for n in range(1, 25)], "domain": "c2.invoices.example"},
    ],
}

LIMITED = """
id: limited
version: 1
title: Limited
appliesTo: [incident]
inputs:
  - {name: deviceIds, title: Devices, type: entity_ids}
configuration:
  schema:
    type: object
    additionalProperties: false
    required: [devicesLimit, label]
    properties:
      devicesLimit: {type: integer, minimum: 1, maximum: 5}
      label: {type: string}
      approvalFromRisk: {enum: [low, medium, high, critical]}
      owners: {type: array, items: {type: string, format: entity-id}, maxItems: 2}
steps:
  - id: isolate
    type: action
    title: Isolate
    actionId: fake.isolate_device
    blastRadius: "{{ config.devicesLimit }}"
    params: {deviceIds: "{{ inputs.deviceIds }}"}
  - {id: logs, type: action, title: Collect logs, actionId: fake.collect_logs}
"""


@pytest.fixture
async def engine() -> PlaybookEngine:
    """The engine on the mock suite's catalog; its sessions are never opened here."""
    sessions = async_sessionmaker(create_async_engine("postgresql+psycopg://none@127.0.0.1:1/x"))
    registry = ConnectorRegistry()
    await build_suite().register(registry)
    await registry.register(FakeConnector())
    await registry.register(OrchestrationConnector(DbChildTaskWriter(sessions)))

    async def defer(_run_id: object) -> None:
        return None

    service = ActionService(sessions, registry, defer=defer)
    library = PlaybookLibrary([*PlaybookLibrary.builtin(), load_playbook(LIMITED)])
    return PlaybookEngine(service, sessions, library)


def _in_force(*values: PlaybookValues, base: CompiledResponse | None = None) -> ResponseInForce:
    compiled = (base or compile_baseline()).with_values(*values)
    return ResponseInForce(7, compiled.sha256(), compiled)


def _limited(values: Mapping[str, JsonValue], version: int = 1) -> PlaybookValues:
    return PlaybookValues.of("limited", version, values)


def _plan(
    engine: PlaybookEngine,
    definition: PlaybookDefinition,
    inputs: Mapping[str, JsonValue],
    response: ResponseInForce,
) -> PlaybookPreview:
    config = resolve(definition, response)
    assert isinstance(config, PlaybookConfigInForce), config
    return engine.plan(
        definition, TICKET, validate_inputs(definition, inputs), started_by=STARTER, config=config
    )


@pytest.mark.parametrize(
    ("playbook_id", "inputs"),
    [(pid, inputs) for pid, cases in INPUTS.items() for inputs in cases],
)
def test_version_1_previews_every_shipped_playbook_as_its_literal_file(
    engine: PlaybookEngine, playbook_id: str, inputs: Mapping[str, JsonValue]
) -> None:
    configured = engine.library.get(playbook_id)
    literal = load_playbook((LITERAL / f"{playbook_id}.yaml").read_text(encoding="utf-8"))
    assert literal.configuration is None
    assert configured.version == literal.version == 1
    with_config = _plan(engine, configured, inputs, baseline_in_force())
    before = engine.plan(literal, TICKET, inputs, started_by=STARTER, config=None)
    assert with_config.configuration is not None
    shown = with_config.model_copy(update={"configuration": None})
    assert canonical(shown) == canonical(before)


def test_the_literal_files_are_main_before_configuration() -> None:
    """The shipped files differ from the literal ones only by the configuration."""
    for playbook_id in INPUTS:
        literal = (LITERAL / f"{playbook_id}.yaml").read_text(encoding="utf-8")
        assert "config." not in literal
        assert "configuration:" not in literal


def test_every_shipped_playbook_has_values_in_version_1() -> None:
    for definition in PlaybookLibrary.builtin():
        assert definition.configuration is not None
        found = resolve(definition, baseline_in_force())
        assert isinstance(found, PlaybookConfigInForce), (definition.id, found)


def test_the_suite_passes_on_version_1(engine: PlaybookEngine) -> None:
    files = {f.stem: f.read_bytes() for f in sorted(SUITE_DIR.glob("*.yaml"))}
    suites = load_suites(files)
    assert run_suites(compile_baseline(), suites).passed
    total, failures = run_preview_suites(engine, suites, baseline_in_force())
    assert total == 5
    assert failures == ()


def test_the_suite_previews_show_what_a_candidate_changes(engine: PlaybookEngine) -> None:
    files = {f.stem: f.read_bytes() for f in sorted(SUITE_DIR.glob("*.yaml"))}
    suites = load_suites(files)
    narrower = PlaybookValues.of(
        "credential-stealer-response",
        1,
        {
            "isolationType": "Full",
            "iocExpirationDays": 90,
            "furtherDevicesLimit": 5,
            "approvalFromRisk": "high",
            "excludedServiceTiers": [],
        },
    )
    candidate = _in_force(narrower)
    assert compare_previews(engine, suites, baseline_in_force(), baseline_in_force()) == ()
    assert compare_previews(engine, suites, baseline_in_force(), candidate) == (
        "credential-stealer-isolates-in-full",
        "credential-stealer-six-further-devices",
    )
    _, failures = run_preview_suites(engine, suites, candidate)
    assert {f.reason for f in failures} == {"approvals_changed"}


def test_the_preview_shows_the_configuration_in_force(engine: PlaybookEngine) -> None:
    definition = engine.library.get("credential-stealer-response")
    response = _in_force()
    preview = _plan(engine, definition, INPUTS["credential-stealer-response"][0], response)
    shown = preview.configuration
    assert shown is not None
    assert shown.response_version == 7
    assert shown.response_sha256 == response.sha256
    entry = compile_baseline().values_for("credential-stealer-response")
    assert entry is not None
    assert shown.config_sha256 == entry.sha256()
    assert shown.values["isolationType"] == "Full"
    dumped = preview.model_dump(mode="json", by_alias=True)["configuration"]
    assert set(dumped) == {"responseVersion", "responseSha256", "configSha256", "values"}


def test_a_configured_value_is_rendered_where_the_playbook_names_it(engine: PlaybookEngine) -> None:
    definition = engine.library.get("credential-stealer-response")
    selective = PlaybookValues.of(
        "credential-stealer-response",
        1,
        {
            "isolationType": "Selective",
            "iocExpirationDays": 30,
            "furtherDevicesLimit": 5,
            "approvalFromRisk": "critical",
            "excludedServiceTiers": [],
        },
    )
    preview = _plan(
        engine, definition, INPUTS["credential-stealer-response"][0], _in_force(selective)
    )
    items = {i.step_id: i for i in preview.items}
    assert items["isolate-device"].params["isolationType"] == "Selective"
    assert items["block-c2-endpoints"].params["expirationDays"] == 30


def test_a_configured_limit_lowers_the_steps_limit_and_asks_for_approval(
    engine: PlaybookEngine,
) -> None:
    """A medium step needs no approval; over the configured limit it needs one."""
    definition = engine.library.get("limited")
    response = _in_force(_limited({"devicesLimit": 2, "label": "x"}))
    three: dict[str, JsonValue] = {"deviceIds": ["device:a", "device:b", "device:c"]}
    preview = _plan(engine, definition, three, response)
    isolate = preview.items[0]
    assert isolate.blast_radius_limit == 2
    assert isolate.exceeds_blast_radius
    assert isolate.approvals_needed == 1
    assert any("configured limit of 2" in r for r in isolate.approval_reasons)
    within = _plan(
        engine, definition, {"deviceIds": list[JsonValue](["device:a", "device:b"])}, response
    )
    assert within.items[0].approvals_needed == 0
    assert not within.items[0].exceeds_blast_radius


def test_the_limit_never_rises_above_the_catalog(engine: PlaybookEngine) -> None:
    """Version 1's limit is 5, the catalog's and the kind's ceiling."""
    definition = engine.library.get("credential-stealer-response")
    two = PlaybookValues.of(
        "credential-stealer-response",
        1,
        {
            "isolationType": "Full",
            "iocExpirationDays": 90,
            "furtherDevicesLimit": 2,
            "approvalFromRisk": "critical",
            "excludedServiceTiers": [],
        },
    )
    two_further_devices = INPUTS["credential-stealer-response"][2]
    at_two = _plan(engine, definition, two_further_devices, _in_force(two))
    item = next(i for i in at_two.items if i.step_id == "isolate-other-devices")
    assert item.blast_radius_limit == 2
    assert not item.exceeds_blast_radius
    v1 = _plan(engine, definition, INPUTS["credential-stealer-response"][1], baseline_in_force())
    item = next(i for i in v1.items if i.step_id == "isolate-other-devices")
    assert item.blast_radius_limit == 5


def test_approval_from_risk_adds_a_gate_before_every_step_at_or_above_it(
    engine: PlaybookEngine,
) -> None:
    """The isolate step is medium risk, the logs step low."""
    definition = engine.library.get("limited")
    one: dict[str, JsonValue] = {"deviceIds": ["device:a"]}
    none = _plan(engine, definition, one, _in_force(_limited({"devicesLimit": 5, "label": "x"})))
    medium = _plan(
        engine,
        definition,
        one,
        _in_force(_limited({"devicesLimit": 5, "label": "x", "approvalFromRisk": "medium"})),
    )
    low = _plan(
        engine,
        definition,
        one,
        _in_force(_limited({"devicesLimit": 5, "label": "x", "approvalFromRisk": "low"})),
    )
    assert [i.approvals_needed for i in none.items] == [0, 0]
    assert [i.approvals_needed for i in medium.items] == [1, 0]
    assert [i.approvals_needed for i in low.items] == [1, 1]
    assert medium.approvals_needed == 1
    assert "configuration: approval from risk medium" in medium.items[0].approval_reasons


def test_approval_from_risk_adds_to_the_approvals_never_replaces_them(
    engine: PlaybookEngine,
) -> None:
    definition = engine.library.get("credential-stealer-response")
    high = PlaybookValues.of(
        "credential-stealer-response",
        1,
        {
            "isolationType": "Full",
            "iocExpirationDays": 90,
            "furtherDevicesLimit": 5,
            "approvalFromRisk": "high",
            "excludedServiceTiers": [],
        },
    )
    v1 = _plan(engine, definition, INPUTS["credential-stealer-response"][0], baseline_in_force())
    gated = _plan(engine, definition, INPUTS["credential-stealer-response"][0], _in_force(high))
    by_step = {i.step_id: i.approvals_needed for i in v1.items}
    for item in gated.items:
        is_high = item.risk_class is not None and item.risk_class.value == "high"
        if item.kind is StepKind.ACTION and is_high:
            assert item.approvals_needed == by_step[item.step_id] + 1
        else:
            assert item.approvals_needed == by_step[item.step_id]


async def test_excluded_tiers_make_the_preview_not_ready(
    engine: PlaybookEngine, monkeypatch: pytest.MonkeyPatch
) -> None:
    definition = engine.library.get("credential-stealer-response")
    tier0 = PlaybookValues.of(
        "credential-stealer-response",
        1,
        {
            "isolationType": "Full",
            "iocExpirationDays": 90,
            "furtherDevicesLimit": 5,
            "approvalFromRisk": "critical",
            "excludedServiceTiers": ["tier0"],
        },
    )
    asked: list[tuple[list[str], frozenset[str]]] = []

    async def hosts(targets: list[str], excluded: frozenset[str]) -> set[str]:
        asked.append((targets, excluded))
        return {DEVICE}

    monkeypatch.setattr(engine, "_excluded_hosts", hosts)
    plan = _plan(engine, definition, INPUTS["credential-stealer-response"][0], _in_force(tier0))
    checked = await engine._with_tiers(plan, plan.configuration)
    assert asked
    assert asked[0][1] == frozenset({"tier0"})
    assert not checked.ready
    excluded = [i.step_id for i in checked.items if "excluded service tier" in (i.error or "")]
    assert excluded == ["isolate-device", "collect-evidence"]
    v1 = _plan(engine, definition, INPUTS["credential-stealer-response"][0], baseline_in_force())
    assert await engine._with_tiers(v1, v1.configuration) is v1
    assert len(asked) == 1


def _refusal(definition: PlaybookDefinition, response: ResponseInForce | None) -> tuple[R, str]:
    found = resolve(definition, response)
    assert isinstance(found, ConfigRefusal), found
    return found.reason, found.path


def test_playbook_config_missing(engine: PlaybookEngine) -> None:
    assert _refusal(engine.library.get("limited"), baseline_in_force()) == (
        R.PLAYBOOK_CONFIG_MISSING,
        "limited",
    )


def test_playbook_config_version_mismatch(engine: PlaybookEngine) -> None:
    response = _in_force(_limited({"devicesLimit": 2, "label": "x"}, version=2))
    assert _refusal(engine.library.get("limited"), response) == (
        R.PLAYBOOK_CONFIG_VERSION_MISMATCH,
        "limited.playbookVersion",
    )


@pytest.mark.parametrize(
    ("values", "path"),
    [
        ({"devicesLimit": "2", "label": "x"}, "schema.properties.devicesLimit.type"),
        ({"devicesLimit": True, "label": "x"}, "schema.properties.devicesLimit.type"),
        ({"devicesLimit": 2}, "schema.required.label"),
        ({"devicesLimit": 2, "label": "x", "extra": 1}, "schema.properties.extra"),
        ({"devicesLimit": 2, "label": "x", "owners": "user:a"}, "schema.properties.owners.type"),
        (
            {"devicesLimit": 2, "label": "x", "owners": ["not an id"]},
            "schema.properties.owners.items.format",
        ),
    ],
)
def test_playbook_config_invalid(
    engine: PlaybookEngine, values: dict[str, JsonValue], path: str
) -> None:
    response = _in_force(_limited(values))
    assert _refusal(engine.library.get("limited"), response) == (R.PLAYBOOK_CONFIG_INVALID, path)


@pytest.mark.parametrize(
    ("values", "path"),
    [
        ({"devicesLimit": 0, "label": "x"}, "schema.properties.devicesLimit.minimum"),
        ({"devicesLimit": 6, "label": "x"}, "schema.properties.devicesLimit.maximum"),
        (
            {"devicesLimit": 2, "label": "x", "approvalFromRisk": "none"},
            "schema.properties.approvalFromRisk.enum",
        ),
        (
            {"devicesLimit": 2, "label": "x", "owners": ["user:a", "user:b", "user:c"]},
            "schema.properties.owners.maxItems",
        ),
    ],
)
def test_playbook_config_outside_bounds(
    engine: PlaybookEngine, values: dict[str, JsonValue], path: str
) -> None:
    response = _in_force(_limited(values))
    assert _refusal(engine.library.get("limited"), response) == (
        R.PLAYBOOK_CONFIG_OUTSIDE_BOUNDS,
        path,
    )


def test_response_config_unavailable(engine: PlaybookEngine) -> None:
    assert _refusal(engine.library.get("ioc-block"), None) == (
        R.RESPONSE_CONFIG_UNAVAILABLE,
        "response",
    )


def test_response_config_unavailable_when_the_snapshot_says_so(engine: PlaybookEngine) -> None:
    snapshot = Snapshot(Availability.UNAVAILABLE, unavailable=(ConfigDomainId.RESPONSE,))
    with activate(snapshot):
        assert response_in_force() is None
        assert _refusal(engine.library.get("ioc-block"), response_in_force())[0] is (
            R.RESPONSE_CONFIG_UNAVAILABLE
        )


def test_playbook_bounds_above_ceiling_fails_at_load() -> None:
    above = LIMITED.replace("fake.isolate_device", "endpoint.isolate").replace(
        "maximum: 5}", "maximum: 6}"
    )
    with pytest.raises(PlaybookLoadError, match="playbook_bounds_above_ceiling"):
        load_playbook(above)


def test_playbook_bounds_above_ceiling_refuses_a_run(engine: PlaybookEngine) -> None:
    """A definition built without the loader is refused before any step."""
    definition = load_playbook(LIMITED.replace("fake.isolate_device", "endpoint.isolate"))
    configuration = definition.configuration
    assert configuration is not None
    schema = configuration.json_schema
    wider = schema.properties["devicesLimit"].model_copy(update={"maximum": 50})
    above = definition.model_copy(
        update={
            "configuration": configuration.model_copy(
                update={
                    "json_schema": schema.model_copy(
                        update={"properties": {**schema.properties, "devicesLimit": wider}}
                    )
                }
            )
        }
    )
    refusal = bounds_above_ceiling(above)
    assert refusal is not None
    assert _refusal(above, _in_force(_limited({"devicesLimit": 2, "label": "x"}))) == (
        R.PLAYBOOK_BOUNDS_ABOVE_CEILING,
        "schema.properties.devicesLimit.maximum",
    )


async def _call(engine: PlaybookEngine, call: str) -> object:
    if call == "preview":
        return await engine.preview("limited", "SEC-INC-48213", {}, requested_by=STARTER)
    return await engine.start(
        "SEC-INC-48213",
        PlaybookStart(playbook_id="limited", idempotency_key=f"k-{uuid4()}"),
        started_by=STARTER,
    )


@pytest.mark.parametrize("call", ["preview", "start"])
async def test_preview_and_start_refuse_before_anything_is_read(
    engine: PlaybookEngine, call: str
) -> None:
    """The engine's sessions point nowhere: a refusal reads and writes nothing."""
    with use_response(compile_baseline()), pytest.raises(PlaybookConfigError) as refused:
        await _call(engine, call)
    assert refused.value.reason is R.PLAYBOOK_CONFIG_MISSING
    assert "label" not in str(refused.value)


def test_a_refusal_names_the_path_never_the_value(engine: PlaybookEngine) -> None:
    secret_looking = "Bearer-abc123"  # noqa: S105 - not a credential, a value to keep out
    response = _in_force(_limited({"devicesLimit": secret_looking, "label": "x"}))
    reason, path = _refusal(engine.library.get("limited"), response)
    assert secret_looking not in path
    assert reason is R.PLAYBOOK_CONFIG_INVALID


def test_the_loaded_version_is_in_force_with_its_number_and_hash() -> None:
    compiled = compile_baseline()
    loaded = LoadedVersion(
        version_id=uuid4(),
        version=3,
        compiled_sha256=compiled.sha256(),
        compiled=compiled,
        commit_sha=None,
        domain=ConfigDomainId.RESPONSE,
    )
    with activate(Snapshot(Availability.READY, others=(loaded,))):
        found = response_in_force()
    assert found is not None
    assert (found.version, found.sha256) == (3, compiled.sha256())


def test_before_any_activation_the_baseline_decides_without_a_number() -> None:
    nothing_bound_and_no_snapshot = contextvars.Context()
    found = nothing_bound_and_no_snapshot.run(response_in_force)
    assert found is not None
    assert found.version is None
    assert found.compiled.to_json() == compile_baseline().to_json()


async def test_the_bound_version_reaches_an_async_test(bound_response: CompiledResponse) -> None:
    """The conftest binds version 1 with the test playbooks for every test."""
    found = response_in_force()
    assert found is not None
    assert found.compiled is bound_response


def test_a_config_placeholder_must_be_declared() -> None:
    undeclared = LIMITED.replace("{{ inputs.deviceIds }}", "{{ config.nothing }}")
    with pytest.raises(PlaybookLoadError, match="undeclared configuration"):
        load_playbook(undeclared)
    no_limit = LIMITED.replace('{{ config.devicesLimit }}"', '{{ config.label }}"')
    with pytest.raises(PlaybookLoadError, match="blastRadius"):
        load_playbook(no_limit)


def test_the_schema_subset_refuses_what_it_does_not_name() -> None:
    for bad in (
        "label: {type: string, pattern: '^a'}",
        "label: {$ref: '#/x'}",
        "label: {type: object}",
        "label: {type: string, minimum: 1}",
    ):
        with pytest.raises(PlaybookLoadError):
            load_playbook(LIMITED.replace("label: {type: string}", bad))
    with pytest.raises(PlaybookLoadError, match="limit"):
        load_playbook(
            LIMITED.replace(
                "devicesLimit: {type: integer, minimum: 1, maximum: 5}",
                "devicesLimit: {type: integer}",
            )
        )
