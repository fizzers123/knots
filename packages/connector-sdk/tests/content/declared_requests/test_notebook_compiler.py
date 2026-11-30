"""The compiler of declared requests (ND1, ND2): one notebook's ``metadata.knots`` plus its
source's manifest to today's ``CompiledDefinition``, each stage refusing with the path the
author wrote."""

import copy
import json
from pathlib import Path
from typing import Final

import pytest

from vibesoar_connector_sdk.content import compile_definition
from vibesoar_connector_sdk.content.capability import read_manifest
from vibesoar_connector_sdk.content.guardrails import DEFAULT_KINDS
from vibesoar_connector_sdk.content.notebooks import (
    CODE_PATH,
    NotebookRefusedError,
    compile_notebook,
    kinds_for,
    read_notebook,
)
from vibesoar_connector_sdk.content.refusals import RefusalReason
from vibesoar_connector_sdk.content.safe_yaml import load_yaml
from vibesoar_connector_sdk.plan import ScriptImplementation
from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.enums import Capability
from vibesoar_contracts.notebooks import NotebookKind, NotebookRefusal

from .conftest import (
    CODE,
    INTAKE,
    ISOLATE,
    REQUESTS,
    Found,
    Json,
    act,
    compiled,
    gold,
    intake,
    manifest_text,
    notebook,
    refused,
    requests,
    script_act,
    silver,
)

ROOT: Final = Path(__file__).resolve().parents[5]
CONNECTORS: Final = ROOT / "connectors"
FIXTURES: Final = Path(__file__).resolve().parents[1] / "fixtures"
FILE: Final = "capabilities/detection/bronze/bronze-defender-xdr.ipynb"


def read_refused(stem: str, data: bytes) -> Found:
    with pytest.raises(NotebookRefusedError) as caught:
        read_notebook(Capability.DETECTION, stem, data)
    return {(r.path, r.reason, r.guardrail) for r in caught.value.refusals}


def requests_of(meta: Json) -> dict[str, Json]:
    found = meta["requests"]
    assert isinstance(found, dict)
    return {k: v for k, v in found.items() if isinstance(v, dict)}


def test_an_intake_notebook_compiles_to_todays_source_definition() -> None:
    """``defender-xdr-v1.yaml`` as a manifest plus one notebook: the same compiled value,
    byte for byte, so the same requests and the same hash."""
    meta = intake()
    declared = requests_of(meta)
    declared["alerts"] = declared.pop("alerts_v2")
    meta["requests"] = dict(declared)
    result = compiled(INTAKE, meta)
    today = compile_definition((FIXTURES / "defender-xdr-v1.yaml").read_bytes())
    assert result.compilation is not None
    assert result.compilation.canonical_json == today.canonical_json
    assert result.compilation.sha256 == today.sha256


def _split(definition: dict[str, JsonValue]) -> tuple[Json, list[tuple[str, Json]]]:
    """A connector definition as NB-020 will write it: the manifest's source, an intake
    notebook for the source block, a requests notebook for the connector block, one Act
    notebook per action.

    A product KNOTS only reads (FT-021, Exabeam) has its own reads as an intake."""
    source_id = str(definition["id"])
    all_requests = definition["requests"]
    assert isinstance(all_requests, dict)
    source = definition.get("source")
    connector = definition.get("connector")
    base_paths: Json = {}
    health: str | None = None
    notebooks: list[tuple[str, Json]] = []
    capability = definition["capabilities"]
    assert isinstance(capability, list)
    home = str(capability[0])

    def request(name: str, record: JsonValue = None) -> Json:
        found = all_requests[name]
        assert isinstance(found, dict)
        return {**found, "record": record} if record is not None else dict(found)

    def reads(block: dict[str, JsonValue]) -> dict[str, Json]:
        found: dict[str, Json] = {}
        for read in ("events", "inventory"):
            plan = block.get(read)
            if isinstance(plan, dict):
                found[str(plan["request"])] = request(str(plan["request"]), plan["record"])
        return found

    if isinstance(source, dict):
        base_paths["source"] = source["basePath"]
        health = str(_mapping(source["health"])["request"])
        declared: dict[str, JsonValue] = {health: request(health), **reads(source)}
        notebooks.append(
            (
                f"bronze-{source_id}",
                {
                    "kind": "bronze_intake",
                    "capability": home,
                    "source": source_id,
                    "outputs": [f"bronze.{source_id}"],
                    "requests": dict(declared),
                },
            )
        )
    if isinstance(connector, dict):
        base_paths["connector"] = connector["basePath"]
        declared = dict[str, JsonValue](reads(connector))
        if isinstance(connector.get("health"), dict):
            health = str(_mapping(connector["health"])["request"])
            declared[health] = request(health)
        queries = _mapping(connector.get("queries") or {})
        for ref in queries.values():
            name = str(_mapping(ref)["request"])
            declared[name] = request(name)
        if queries:
            notebooks.append(
                (
                    f"bronze-{source_id}-requests",
                    {
                        "kind": "bronze_requests",
                        "capability": home,
                        "source": source_id,
                        "outputs": [f"bronze.{source_id}"],
                        "requests": dict(declared),
                        "queryKinds": [*sorted(queries)],
                    },
                )
            )
        a_product_knots_only_reads = (
            not queries and not connector.get("actions") and not isinstance(source, dict)
        )
        if a_product_knots_only_reads:
            base_paths["source"] = connector["basePath"]
            notebooks.append(
                (
                    f"bronze-{source_id}",
                    {
                        "kind": "bronze_intake",
                        "capability": home,
                        "source": source_id,
                        "outputs": [f"bronze.{source_id}"],
                        "requests": dict(declared),
                    },
                )
            )
        for action, ref in _mapping(connector.get("actions") or {}).items():
            name = str(_mapping(ref)["request"])
            stem = "act-" + source_id + "-" + action.replace(".", "-").replace("_", "-")
            notebooks.append(
                (
                    stem,
                    {
                        "kind": "act",
                        "capability": home,
                        "source": source_id,
                        "action": action,
                        "requests": {name: request(name)},
                    },
                )
            )
    manifest: Json = {
        "product": definition["product"],
        "capabilities": definition["capabilities"],
        "auth": definition["auth"],
        "headers": definition.get("headers", {}),
        "basePaths": base_paths,
        "limits": definition.get("limits", {}),
    }
    if health is not None:
        manifest["health"] = health
    return manifest, notebooks


def _mapping(value: JsonValue) -> dict[str, JsonValue]:
    assert isinstance(value, dict)
    return value


@pytest.mark.parametrize(
    "folder", sorted(p.name for p in CONNECTORS.iterdir() if (p / "connector.yaml").is_file())
)
def test_every_shipped_definition_compiles_the_same_as_notebooks(folder: str) -> None:
    """Each block of today's ``connectors/<id>/connector.yaml`` reappears in the notebook
    that takes it over, with the same request specs, mappings, queries and actions.

    A read-only product's own reads become the intake's source block (FT-021)."""
    data = (CONNECTORS / folder / "connector.yaml").read_bytes()
    today = compile_definition(data).compiled
    definition = load_yaml(data)
    source, notebooks = _split(definition)
    capabilities = definition["capabilities"]
    assert isinstance(capabilities, list)
    home = str(capabilities[0])
    capability = Capability(home)
    text = json.dumps(
        {
            "schemaVersion": 1,
            "capability": capability.value,
            "sources": {folder: source},
        }
    )
    manifest = read_manifest(capability, text)
    namespaces = frozenset(
        action.split(".", 1)[0]
        for _, meta in notebooks
        if isinstance(action := meta.get("action"), str)
    )
    assert notebooks
    for stem, meta in notebooks:
        read = read_notebook(capability, stem, notebook(meta))
        result = compile_notebook(read, manifest.source(folder), namespaces=namespaces)
        mine = result.compiled
        assert mine is not None, stem
        assert (mine.auth, mine.headers, mine.limits, mine.product) == (
            today.auth,
            today.headers,
            today.limits,
            today.product,
        )
        for name, spec in mine.requests.items():
            assert spec == today.requests[name], (stem, name)
        a_read_only_products_intake = (
            read.kind is NotebookKind.BRONZE_INTAKE and today.source is None
        )
        if a_read_only_products_intake:
            assert today.connector is not None
            assert mine.source is not None
            assert (mine.source.base_path, mine.source.health) == (
                today.connector.base_path,
                today.connector.health,
            )
            assert (mine.source.events, mine.source.inventory) == (
                today.connector.events,
                today.connector.inventory,
            )
        elif read.kind is NotebookKind.BRONZE_INTAKE:
            assert mine.source == today.source
        elif read.kind is NotebookKind.BRONZE_REQUESTS:
            assert today.connector is not None
            assert mine.connector is not None
            assert mine.connector.queries == today.connector.queries
            assert (mine.connector.events, mine.connector.inventory) == (
                today.connector.events,
                today.connector.inventory,
            )
            assert mine.connector.health == today.connector.health
        else:
            assert today.connector is not None
            assert mine.connector is not None
            action = str(meta["action"])
            assert mine.connector.actions == {action: today.connector.actions[action]}


def test_a_requests_notebook_answers_its_kinds_with_its_shared_request() -> None:
    result = compiled(REQUESTS, requests()).compiled
    assert result is not None
    assert result.source is None
    assert result.connector is not None
    assert result.connector.base_path == "/mde/api"
    assert result.connector.health == "health"
    assert dict(result.connector.queries) == {
        kind: "query"
        for kind in ("device", "device_timeline", "alerts", "machine_actions", "indicators")
    }


def test_a_query_kind_takes_the_request_of_its_own_name() -> None:
    meta = requests()
    declared = requests_of(meta)
    declared["device"] = {**declared["query"], "path": "/devices/{{ query.kind | segment }}"}
    meta["requests"] = dict(declared)
    result = compiled(REQUESTS, meta).compiled
    assert result is not None
    assert result.connector is not None
    assert result.connector.queries["device"] == "device"
    assert result.connector.queries["alerts"] == "query"


def test_a_query_kind_without_one_answering_request_is_refused() -> None:
    meta = requests()
    declared = requests_of(meta)
    declared["other"] = copy.deepcopy(declared["query"])
    meta["requests"] = dict(declared)
    assert ("metadata.knots.queryKinds[0]", RefusalReason.INVALID_VALUE, None) in refused(
        REQUESTS, meta
    )
    meta["requests"] = {"health": declared["health"]}
    found = refused(REQUESTS, meta)
    assert ("metadata.knots.queryKinds[0]", RefusalReason.REQUEST_NOT_DECLARED, None) in found


def test_a_record_in_a_requests_notebook_is_the_products_own_read() -> None:
    """defender-office's ``message_trace``: events at the connector base path."""
    meta = requests()
    declared = requests_of(meta)
    declared["message_trace"] = {
        "effect": "read",
        "method": "GET",
        "path": "/messageTrace",
        "query": {"since": "{{ cursor.since | iso8601 }}", "top": "{{ page.size }}"},
        "response": {"envelope": {"list": "value", "next": "@odata.nextLink"}},
        "record": {"id": "/id", "kind": {"const": "message"}, "occurredAt": "/received"},
    }
    meta["requests"] = dict(declared)
    result = compiled(REQUESTS, meta).compiled
    assert result is not None
    assert result.connector is not None
    assert result.connector.events is not None
    assert result.connector.events.request == "message_trace"


def test_an_act_notebook_with_several_requests_is_its_actions_script() -> None:
    result = compiled(ISOLATE, script_act(), code=CODE)
    assert result.compiled is not None
    assert result.compiled.connector is not None
    implementation = result.compiled.connector.actions["endpoint.isolate"]
    assert isinstance(implementation, ScriptImplementation)
    assert implementation.uses == ("machines_by_name", "machine_isolate")
    assert implementation.script_sha256 == result.notebook.code_sha256
    with pytest.raises(NotebookRefusedError) as caught:
        compiled(ISOLATE, script_act(), test=None)
    assert caught.value.reasons() == {("metadata.knots.action", RefusalReason.SCRIPT_TEST_MISSING)}


def test_an_act_notebook_declares_no_record_and_more_than_its_health() -> None:
    meta = act()
    requests_of(meta)["action"]["record"] = {"id": "/id"}
    assert refused(ISOLATE, meta) == {
        ("metadata.knots.requests.action.record", RefusalReason.UNKNOWN_KEY, None)
    }
    only_health = act(health={"effect": "read", "method": "GET", "path": "/health"})
    assert refused(ISOLATE, only_health) == {
        ("metadata.knots.requests", RefusalReason.REQUEST_NOT_DECLARED, None)
    }


def test_the_flow_kinds_compile_to_nothing() -> None:
    for stem, meta in (("silver-defender-xdr", silver()), ("gold", gold())):
        result = compiled(stem, meta)
        assert result.compilation is None
        assert result.compiled is None


def test_a_mapping_refusal_names_the_requests_record() -> None:
    meta = intake()
    record = requests_of(meta)["alerts_v2"]["record"]
    assert isinstance(record, dict)
    del record["occurredAt"]
    assert refused(INTAKE, meta) == {
        (
            "metadata.knots.requests.alerts_v2.record.occurredAt",
            RefusalReason.MAPPING_FIELD_MISSING,
            None,
        )
    }


def test_an_intake_declares_the_manifests_health_request() -> None:
    meta = intake()
    del requests_of(meta)["health"]
    meta["requests"] = {"alerts_v2": requests_of(intake())["alerts_v2"]}
    assert refused(INTAKE, meta) == {
        ("metadata.knots.requests", RefusalReason.REQUEST_NOT_DECLARED, None)
    }
    manifest = manifest_text("    health: health\n    limits", "    limits")
    assert refused(INTAKE, intake(), manifest) == {
        ("sources.defender-xdr.health", RefusalReason.MISSING_KEY, None)
    }


def test_an_intake_needs_the_source_base_path() -> None:
    manifest = manifest_text(
        "basePaths: { source: /graph/defender-xdr/v1.0/security }",
        "basePaths: { connector: /graph/defender-xdr/v1.0/security }",
    )
    assert refused(INTAKE, intake(), manifest) == {
        ("sources.defender-xdr.basePaths.source", RefusalReason.MISSING_KEY, None)
    }


def test_one_events_and_one_inventory_read_per_intake() -> None:
    meta = intake()
    declared = requests_of(meta)
    declared["alerts_v3"] = copy.deepcopy(declared["alerts_v2"])
    meta["requests"] = dict(declared)
    assert refused(INTAKE, meta) == {
        ("metadata.knots.requests.alerts_v3.record", RefusalReason.INVALID_VALUE, None)
    }


def test_an_intake_request_without_a_record_is_unused() -> None:
    meta = intake()
    declared = requests_of(meta)
    declared["extra"] = {"effect": "read", "method": "GET", "path": "/extra"}
    meta["requests"] = dict(declared)
    assert refused(INTAKE, meta) == {
        ("metadata.knots.requests.extra", RefusalReason.REQUEST_UNUSED, None)
    }


def test_a_named_statement_refusal_names_the_metadata() -> None:
    meta = requests()
    meta["queryKinds"] = ["hunt"]
    meta["requests"] = {
        "hunt": {
            "effect": "read",
            "method": "POST",
            "path": "/statements",
            "body": {"warehouse_id": "5f3a9c1e7b2d4a60"},
            "statements": {
                "sign_ins": {
                    "views": ["sec_lake.hunting.sign_ins"],
                    "text": "SELECT user_id FROM sec_lake.hunting.sign_ins; DROP TABLE x",
                }
            },
        }
    }
    found = refused(REQUESTS, meta)
    paths = {path for path, _, _ in found}
    assert "metadata.knots.requests.hunt.statements.sign_ins.text" in paths
    assert all(path.startswith("metadata.knots.") for path in paths)


def test_the_notebook_file_is_checked_before_its_metadata() -> None:
    assert read_refused(INTAKE, b"x" * (2 * 1024 * 1024 + 1)) == {
        ("document", RefusalReason.TOO_LARGE, None)
    }
    assert read_refused(INTAKE, b"{nope") == {("document", RefusalReason.INVALID_VALUE, None)}
    assert read_refused(INTAKE, b"\xff") == {("document", RefusalReason.NOT_UTF8, None)}
    assert read_refused(INTAKE, b'{"a": 1, "a": 2}') == {
        ("document", RefusalReason.DUPLICATE_KEY, None)
    }
    assert read_refused(INTAKE, b'{"a": NaN}') == {("document", RefusalReason.INVALID_VALUE, None)}
    assert read_refused(INTAKE, b"[]") == {("document", RefusalReason.NOT_A_MAPPING, None)}
    old = notebook(intake()).replace(b'"nbformat": 4', b'"nbformat": 3')
    assert read_refused(INTAKE, old) == {("nbformat", RefusalReason.INVALID_VALUE, None)}
    assert read_refused(INTAKE, notebook(None)) == {
        ("metadata.knots", RefusalReason.MISSING_KEY, None)
    }


def test_cells_are_text() -> None:
    document = json.loads(notebook(intake()))
    document["cells"][1]["source"] = 7
    document["cells"].append({"cell_type": "widget"})
    found = read_refused(INTAKE, json.dumps(document).encode())
    assert found == {
        ("cells[1].source", RefusalReason.WRONG_TYPE, None),
        ("cells[2]", RefusalReason.INVALID_VALUE, None),
    }


def test_metadata_follows_the_safe_loaders_rules() -> None:
    meta = intake()
    requests_of(meta)["alerts_v2"]["path"] = "/alerts‮v2"
    assert read_refused(INTAKE, notebook(meta)) == {
        ("metadata.knots.requests.alerts_v2.path", RefusalReason.CONTROL_CHARACTER, None)
    }
    look_alike = intake()
    requests_of(look_alike)["alerts_v2"]["quеry"] = {}  # noqa: RUF001 - a Cyrillic look-alike
    assert read_refused(INTAKE, notebook(look_alike)) == {
        ("metadata.knots.requests.alerts_v2.qu_ry", RefusalReason.NON_ASCII_KEY, None)
    }
    big = intake()
    big["schedule"] = {"everySeconds": 2**60}
    assert ("metadata.knots.schedule.everySeconds", RefusalReason.NUMBER_TOO_LARGE, None) in (
        read_refused(INTAKE, notebook(big))
    )


def test_a_key_spelled_as_its_python_name_is_unknown() -> None:
    meta = requests()
    meta["query_kinds"] = meta.pop("queryKinds")
    assert read_refused(REQUESTS, notebook(meta)) == {
        ("metadata.knots.query_kinds", RefusalReason.UNKNOWN_KEY, None)
    }
    hidden = act()
    requests_of(hidden)["action"]["dry_run"] = requests_of(hidden)["action"].pop("dryRun")
    assert read_refused(ISOLATE, notebook(hidden)) == {
        ("metadata.knots.requests.action.dry_run", RefusalReason.UNKNOWN_KEY, None)
    }


def test_the_contract_floor_refuses_with_the_metadata_path() -> None:
    meta = intake()
    requests_of(meta)["alerts_v2"]["method"] = "TRACE"
    assert read_refused(INTAKE, notebook(meta)) == {
        ("metadata.knots.requests.alerts_v2.method", RefusalReason.INVALID_VALUE, None)
    }
    no_requests = {**intake(), "requests": {}}
    assert read_refused(INTAKE, notebook(no_requests)) == {
        ("metadata.knots", RefusalReason.INVALID_VALUE, None)
    }


def test_the_file_name_says_the_kind_the_source_and_the_action() -> None:
    assert read_refused(REQUESTS, notebook(intake())) == {
        ("metadata.knots.kind", NotebookRefusal.KIND_MISMATCH, None)
    }
    assert read_refused("bronze-sentinel", notebook(intake())) == {
        ("metadata.knots.source", NotebookRefusal.KIND_MISMATCH, None)
    }
    assert read_refused("act-defender-endpoint-endpoint-release-isolation", notebook(act())) == {
        ("metadata.knots.action", NotebookRefusal.KIND_MISMATCH, None)
    }
    assert read_refused("act-defender-xdr-endpoint-isolate", notebook(act())) == {
        ("metadata.knots.source", NotebookRefusal.KIND_MISMATCH, None)
    }
    assert read_refused("notes", notebook(intake())) == {
        ("document", NotebookRefusal.KIND_MISMATCH, None)
    }


def test_the_folder_is_the_capability() -> None:
    with pytest.raises(NotebookRefusedError) as caught:
        read_notebook(Capability.SANDBOX, INTAKE, notebook(intake()))
    assert caught.value.reasons() == {("metadata.knots.capability", NotebookRefusal.FOLDER_RULES)}


def test_a_gold_output_is_a_dataset_of_the_contract() -> None:
    meta = gold()
    meta["outputs"] = ["gold.detection.alerts", "gold.detection.everything"]
    assert read_refused("gold", notebook(meta)) == {
        ("metadata.knots.outputs[1]", NotebookRefusal.GOLD_OUTPUT_OUTSIDE_CONTRACT, None)
    }


def test_the_source_must_be_the_manifests() -> None:
    read = read_notebook(Capability.DETECTION, INTAKE, notebook(intake()))
    manifest = read_manifest(Capability.DETECTION, manifest_text())
    with pytest.raises(NotebookRefusedError) as caught:
        compile_notebook(read, manifest.source("defender-endpoint"))
    assert caught.value.reasons() == {("metadata.knots.source", NotebookRefusal.FOLDER_RULES)}


def test_hashes_of_the_notebook_its_code_its_requests_and_its_manifest() -> None:
    one = compiled(INTAKE, intake())
    other_code = compiled(INTAKE, intake(), code="import knots\n")
    assert one.notebook.sha256 != other_code.notebook.sha256
    assert one.notebook.code_sha256 != other_code.notebook.code_sha256
    assert one.notebook.requests_sha256 == other_code.notebook.requests_sha256
    assert one.manifest_sha256 == other_code.manifest_sha256
    assert one.notebook.code == CODE
    assert one.notebook_id == "detection/bronze-defender-xdr"
    assert one.notebook.path == FILE


def test_the_compiled_value_verifies_with_the_notebooks_kinds() -> None:
    result = compiled(REQUESTS, requests())
    assert result.compilation is not None
    data, digest = result.compilation.canonical_json, result.compilation.sha256
    assert result.verify(data, digest) == result.compiled
    with pytest.raises(ValueError, match="hash_mismatch"):
        result.verify(data, "0" * 64)


def test_kinds_for_narrows_only_ambiguous_query_names() -> None:
    narrowed = kinds_for(frozenset({"entra"}))
    names = [k.id for k in narrowed.queries.values() if k.name == "user"]
    assert names == ["entra.user"]
    assert len(narrowed.queries) == len(DEFAULT_KINDS.queries) - 1
    assert kinds_for(frozenset()) is DEFAULT_KINDS
    assert kinds_for(frozenset({"nothing"})).queries == DEFAULT_KINDS.queries


def test_the_diff_path_of_an_act_notebooks_code() -> None:
    result = compiled(ISOLATE, script_act())
    assert result.layout is not None
    assert result.layout.locate("connector.actions.endpoint.isolate.scriptSha256", diff=True) == (
        result.notebook.path,
        CODE_PATH,
    )
    assert result.layout.locate("connector.actions.endpoint.isolate.uses[1]") == (
        result.notebook.path,
        "metadata.knots.requests.machine_isolate",
    )
