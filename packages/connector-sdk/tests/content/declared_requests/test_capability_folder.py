"""The capability folder (ND14): allowed files, sizes, links and folders, the manifest, one
home per source (NB2) and one meaning per request name of a source (ND1)."""

import copy
from pathlib import Path

import pytest

from vibesoar_connector_sdk.content.capability import (
    MANIFEST_FILE,
    check_homes,
    notebook_test_file,
    read_capability,
    read_capability_directory,
    read_manifest,
)
from vibesoar_connector_sdk.content.layout import file_of
from vibesoar_connector_sdk.content.notebooks import NotebookRefusedError
from vibesoar_connector_sdk.content.refusals import RefusalReason
from vibesoar_contracts.config import DEFAULT_OWNER_GROUP
from vibesoar_contracts.enums import Capability
from vibesoar_contracts.notebooks import NotebookRefusal

from .conftest import (
    ACTION,
    HEALTH,
    INTAKE,
    ISOLATE,
    RELEASE,
    REQUESTS,
    TEST,
    Json,
    act,
    folder,
    folder_files,
    intake,
    manifest_text,
    notebook,
    requests,
)

FOLDER = "capabilities/detection"
SHIPPED = Path(__file__).resolve().parents[5] / "capabilities"
"""The release's ``capabilities/`` (NB-020)."""
Rule = tuple[str, str, RefusalReason | None]


def rules(files: dict[str, bytes], capability: Capability = Capability.DETECTION) -> set[Rule]:
    with pytest.raises(NotebookRefusedError) as caught:
        read_capability(capability, files)
    found: set[Rule] = set()
    for refusal in caught.value.refusals:
        assert refusal.reason is NotebookRefusal.FOLDER_RULES
        found.add((refusal.file, refusal.path, refusal.detail))
    return found


def test_the_folder_reads_and_compiles() -> None:
    checked = folder()
    assert set(checked.stems) == {
        INTAKE,
        REQUESTS,
        ISOLATE,
        "silver-defender-xdr",
        "gold",
    }
    assert f"{FOLDER}/{MANIFEST_FILE}" in checked.file_hashes
    assert len(checked.content_sha256) == 64
    result = checked.compile()
    assert result.refused == ()
    assert set(result.notebooks) == set(checked.stems)
    assert result.notebooks[REQUESTS].compiled is not None
    result.raise_if_refused()


def test_the_content_hash_follows_every_file() -> None:
    files = folder_files()
    other = dict(files)
    other["tests/test_gold.py"] = TEST + b"# changed\n"
    assert folder(files).content_sha256 != folder(other).content_sha256


@pytest.mark.parametrize(
    "path",
    [
        "README.md",
        "notes.ipynb",
        "Bronze-defender-xdr.ipynb",
        "bronze-defender-xdr.py",
        "tests/conftest.py",
        "tests/helpers/test_x.py",
        "scenarios/x.yaml",
        "fixtures/defender-xdr.json",
        "automations/isolate-critical-edr/scenarios/x.yaml",
        "kernels/state.json",
        "../flows/x.ipynb",
    ],
)
def test_a_file_outside_the_rules_is_refused(path: str) -> None:
    files = {**folder_files(), path: b"{}"}
    assert rules(files) == {(f"{FOLDER}/{path}", _files_path(path), RefusalReason.FILE_NOT_ALLOWED)}


@pytest.mark.parametrize(
    ("path", "reason"),
    [
        ("bronze-defender-xdr.ipynb", RefusalReason.FLAT_LAYOUT),
        ("gold.ipynb", RefusalReason.FLAT_LAYOUT),
        ("silver/bronze-defender-xdr.ipynb", RefusalReason.WRONG_TIER_FOLDER),
        ("tests/gold.ipynb", RefusalReason.WRONG_TIER_FOLDER),
        ("bronze/silver-defender-xdr.ipynb", RefusalReason.WRONG_TIER_FOLDER),
        ("enrich/decide-detection-rules.ipynb", RefusalReason.WRONG_TIER_FOLDER),
    ],
)
def test_a_notebook_outside_its_kinds_folder_is_refused(path: str, reason: RefusalReason) -> None:
    """FT-012: the flat layout of before the move and a wrong folder are folder rules."""
    files = dict(folder_files())
    stem = path.rsplit("/", 1)[-1].removesuffix(".ipynb")
    files.pop(file_of(stem), None)
    files[path] = notebook(intake())
    assert (f"{FOLDER}/{path}", _files_path(path), reason) in rules(files)


def test_history_reads_the_flat_layout_of_before_the_move() -> None:
    """A version registered before FT-012's move is read at its commit as it was."""
    files = folder_files()
    flat = {(k.split("/", 1)[1] if k.endswith(".ipynb") else k): v for k, v in files.items()}
    assert any("/" not in k and k.endswith(".ipynb") for k in flat)
    with pytest.raises(NotebookRefusedError):
        read_capability(Capability.DETECTION, flat)
    old = read_capability(Capability.DETECTION, flat, history=True)
    new = read_capability(Capability.DETECTION, files)
    assert old.stems == new.stems
    assert all(old.notebook(s) == new.notebook(s) for s in new.stems)
    assert old.notebook_files[INTAKE] == f"{INTAKE}.ipynb"
    assert new.notebook_files[INTAKE] == f"bronze/{INTAKE}.ipynb"
    misplaced = {**flat, "silver/gold.ipynb": b"{}"}
    with pytest.raises(NotebookRefusedError):
        read_capability(Capability.DETECTION, misplaced, history=True)


def _files_path(path: str) -> str:
    from vibesoar_connector_sdk.content.refusals import schema_path

    return schema_path("files", *path.split("/"))


@pytest.mark.parametrize(
    "path",
    [
        "tests/test_bronze_sentinel.py",
        "scenarios/bronze-sentinel/contain.yaml",
        "fixtures/sentinel/alerts.json",
    ],
)
def test_tests_scenarios_and_fixtures_belong_to_the_folder(path: str) -> None:
    files = {**folder_files(), path: b"{}"}
    assert rules(files) == {(f"{FOLDER}/{path}", _files_path(path), RefusalReason.FILE_NOT_ALLOWED)}


def test_tests_scenarios_payloads_and_fixtures_are_allowed() -> None:
    files = {
        **folder_files(),
        "scenarios/bronze-defender-xdr/credential-stealer.yaml": b"id: x\n",
        "scenarios/bronze-defender-xdr/payloads/credential-stealer.json": b"{}",
        "fixtures/defender-xdr/alerts_v2.json": b"{}",
    }
    assert notebook_test_file(INTAKE) == "tests/test_bronze_defender_xdr.py"
    read_capability(Capability.DETECTION, files)


def test_automation_scenarios_live_in_orchestration_only() -> None:
    files = {
        MANIFEST_FILE: b"schemaVersion: 1\ncapability: orchestration\nownerGroupId: soc-leads\n",
        "automations/isolate-critical-edr/scenarios/critical.yaml": b"id: x\n",
        "automations/isolate-critical-edr/scenarios/payloads/critical.json": b"{}",
    }
    assert read_capability(Capability.ORCHESTRATION, files).stems == ()


def test_sizes_encoding_and_the_manifest() -> None:
    files = folder_files()
    files[file_of(INTAKE)] = b" " * (2 * 1024 * 1024 + 1)
    files["tests/test_gold.py"] = b"\xff"
    del files[MANIFEST_FILE]
    assert rules(files) == {
        (
            f"{FOLDER}/bronze/{INTAKE}.ipynb",
            "files.bronze.bronze-defender-xdr.ipynb",
            RefusalReason.TOO_LARGE,
        ),
        (f"{FOLDER}/tests/test_gold.py", "files.tests.test_gold.py", RefusalReason.NOT_UTF8),
        (f"{FOLDER}/capability.yaml", "files.capability.yaml", RefusalReason.FILE_MISSING),
    }
    big = {**folder_files(), MANIFEST_FILE: b"#" * (256 * 1024 + 1)}
    assert rules(big) == {
        (f"{FOLDER}/capability.yaml", "files.capability.yaml", RefusalReason.TOO_LARGE)
    }


def test_the_folder_ceiling_is_8_mib() -> None:
    files = folder_files()
    for index in range(5):
        files[f"fixtures/defender-xdr/page_{index}.json"] = b" " * (2 * 1024 * 1024)
    assert rules(files) == {(FOLDER, "files", RefusalReason.FOLDER_TOO_LARGE)}


def test_a_symbolic_link_or_another_folder_on_disk_is_refused(tmp_path: Path) -> None:
    directory = tmp_path / "detection"
    for relative, data in folder_files().items():
        target = directory / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
    assert read_capability_directory(directory).stems
    (directory / "fixtures").mkdir()
    (directory / "fixtures" / "defender-xdr").symlink_to(tmp_path)
    with pytest.raises(NotebookRefusedError) as caught:
        read_capability_directory(directory)
    assert caught.value.reasons() == {("files.fixtures.defender-xdr", NotebookRefusal.FOLDER_RULES)}
    (directory / "fixtures" / "defender-xdr").unlink()
    (directory / "kernels").mkdir()
    (directory / "kernels" / "state.json").write_bytes(b"{}")
    with pytest.raises(NotebookRefusedError) as caught:
        read_capability_directory(directory)
    assert caught.value.reasons() == {("files.kernels.state.json", NotebookRefusal.FOLDER_RULES)}
    with pytest.raises(NotebookRefusedError):
        read_capability_directory(tmp_path / "nothing")


def test_the_manifest_is_the_folders_and_names_contract_datasets() -> None:
    with pytest.raises(NotebookRefusedError) as caught:
        read_manifest(Capability.SANDBOX, manifest_text())
    assert ("capability", NotebookRefusal.FOLDER_RULES) in caught.value.reasons()
    text = manifest_text(
        "datasets: [alerts, detection_events, indicators]", "datasets: [alerts, x]"
    )
    with pytest.raises(NotebookRefusedError) as caught:
        read_manifest(Capability.DETECTION, text)
    assert caught.value.reasons() == {("datasets[1]", NotebookRefusal.GOLD_OUTPUT_OUTSIDE_CONTRACT)}


def test_the_manifest_goes_through_the_safe_loader_and_camel_case_keys() -> None:
    for text, expected in (
        (manifest_text("ownerGroupId: soc-l2", "ownerGroupId: &a soc-l2"), "yaml_anchor"),
        (manifest_text("pageSize: 500, maxPages", "page_size: 500, maxPages"), "unknown_key"),
        (
            manifest_text("basePaths: { source: /graph", "base_paths: { source: /graph"),
            "unknown_key",
        ),
        (
            manifest_text("health: health\n    limits", "health: yes\n    limits"),
            "ambiguous_scalar",
        ),
    ):
        with pytest.raises(NotebookRefusedError) as caught:
            read_manifest(Capability.DETECTION, text)
        assert {r.reason.value for r in caught.value.refusals} == {expected}, text
        assert all(r.file == f"{FOLDER}/capability.yaml" for r in caught.value.refusals)


def test_the_manifest_declares_its_owner_team() -> None:
    """NB-093, ADR 0024. Without an owner team the folder still reads; the gate refuses
    where K5 needs it (O4)."""
    assert read_manifest(Capability.DETECTION, manifest_text()).owner_group_id == "soc-l2"
    central = manifest_text("ownerGroupId: soc-l2", f"ownerGroupId: {DEFAULT_OWNER_GROUP}")
    assert read_manifest(Capability.DETECTION, central).owner_group_id == DEFAULT_OWNER_GROUP

    without = read_manifest(Capability.DETECTION, manifest_text("ownerGroupId: soc-l2\n", ""))
    assert without.owner_group_id is None
    assert without.manifest.owner_group_id is None


@pytest.mark.parametrize(
    ("value", "reason"),
    [
        ('"SOC L2"', RefusalReason.INVALID_VALUE),
        ('"../ciso-office"', RefusalReason.INVALID_VALUE),
        ('""', RefusalReason.INVALID_VALUE),
        ("[soc-l2, iam]", RefusalReason.WRONG_TYPE),
        ("{ team: soc-l2 }", RefusalReason.WRONG_TYPE),
        ('"' + "a" * 65 + '"', RefusalReason.INVALID_VALUE),
    ],
)
def test_an_owner_team_is_one_group_id(value: str, reason: RefusalReason) -> None:
    text = manifest_text("ownerGroupId: soc-l2", f"ownerGroupId: {value}")
    with pytest.raises(NotebookRefusedError) as caught:
        read_manifest(Capability.DETECTION, text)
    assert caught.value.reasons() == {("ownerGroupId", reason)}, value


def test_one_owner_key_and_only_the_contracts_name_for_it() -> None:
    for text, expected in (
        (manifest_text("ownerGroupId: soc-l2", "owner: soc-l2"), "unknown_key"),
        (manifest_text("ownerGroupId: soc-l2", "owner_group_id: soc-l2"), "unknown_key"),
        (
            manifest_text("ownerGroupId: soc-l2", "ownerGroupId: soc-l2\nownerGroupId: iam"),
            "duplicate_key",
        ),
    ):
        with pytest.raises(NotebookRefusedError) as caught:
            read_manifest(Capability.DETECTION, text)
        assert {r.reason.value for r in caught.value.refusals} == {expected}, text


@pytest.mark.parametrize("capability", list(Capability))
def test_every_shipped_capability_keeps_todays_owner_group(capability: Capability) -> None:
    """ADR 0024 M1 and O7: every capability starts with the single owner group of K5, so
    the demo's owner approvals (the CISO office's ``sbrunner``: the Act change of
    ``scripts/demo_capabilities.py --changes``, UEBA's ``databricks-lakehouse``) stay."""
    data = (SHIPPED / capability.value / MANIFEST_FILE).read_bytes()
    assert read_manifest(capability, data).owner_group_id == DEFAULT_OWNER_GROUP
    assert read_capability_directory(SHIPPED / capability.value).manifest.owner_group_id == (
        DEFAULT_OWNER_GROUP
    )


def test_a_source_serves_its_home_capability() -> None:
    text = manifest_text(
        "    capabilities: [detection]\n    auth:\n", "    capabilities: [ueba]\n    auth:\n"
    )
    with pytest.raises(NotebookRefusedError) as caught:
        read_manifest(Capability.DETECTION, text)
    assert caught.value.reasons() == {("document", RefusalReason.INVALID_VALUE)}


def test_one_home_per_source() -> None:
    detection = read_manifest(Capability.DETECTION, manifest_text())
    ueba_text = (
        "schemaVersion: 1\ncapability: ueba\ndatasets: [user_activity]\nsources:\n"
        + manifest_text().split("sources:\n", 1)[1].replace("[detection]", "[ueba, detection]")
    )
    ueba = read_manifest(Capability.UEBA, ueba_text)
    found = check_homes([detection, ueba])
    assert {(r.file, r.path, r.reason) for r in found} == {
        (f"{FOLDER}/capability.yaml", f"sources.{s}", NotebookRefusal.SOURCE_HOMED_TWICE)
        for s in ("defender-xdr", "defender-endpoint")
    } | {
        ("capabilities/ueba/capability.yaml", f"sources.{s}", NotebookRefusal.SOURCE_HOMED_TWICE)
        for s in ("defender-xdr", "defender-endpoint")
    }
    assert check_homes([detection]) == ()
    sync = found[0].sync_refused()
    assert sync is not None
    assert sync.reason is NotebookRefusal.SOURCE_HOMED_TWICE


def test_a_notebook_of_a_source_homed_elsewhere_is_refused() -> None:
    sentinel: Json = {**intake(), "source": "sentinel", "outputs": ["bronze.sentinel"]}
    files = folder_files(bronze_sentinel=sentinel)
    result = folder(files).compile()
    assert {(r.file, r.path, r.reason) for r in result.refused} == {
        (
            f"{FOLDER}/bronze/bronze-sentinel.ipynb",
            "metadata.knots.source",
            NotebookRefusal.FOLDER_RULES,
        )
    }
    assert "bronze-sentinel" not in result.notebooks


def test_the_portals_silver_has_no_bronze() -> None:
    portal: Json = {
        "kind": "silver",
        "capability": "detection",
        "source": "portal",
        "inputs": [{"dataset": "bronze.portal"}],
        "outputs": ["silver.signals"],
    }
    result = folder(folder_files(silver_portal=portal)).compile()
    assert result.refused == ()
    assert "silver-portal" in result.notebooks


def test_two_declarations_of_one_request_conflict() -> None:
    """ND1: a request name means one request per source."""
    release = act("endpoint.release_isolation")
    same = folder(folder_files(**{RELEASE.replace("-", "_"): release})).compile()
    assert same.refused == ()
    changed = act("endpoint.release_isolation")
    request = changed["requests"]
    assert isinstance(request, dict)
    request["action"] = {**copy.deepcopy(ACTION), "path": "/release/{{ action.id | segment }}"}
    result = folder(folder_files(**{RELEASE.replace("-", "_"): changed})).compile()
    assert {(r.file, r.path, r.reason, r.request_names) for r in result.refused} == {
        (
            f"{FOLDER}/act/{stem}.ipynb",
            "metadata.knots.requests.action",
            NotebookRefusal.REQUEST_CONFLICT,
            ("action",),
        )
        for stem in (ISOLATE, RELEASE)
    }
    assert ISOLATE not in result.notebooks
    assert RELEASE not in result.notebooks
    assert REQUESTS in result.notebooks
    sync = result.refused[0].sync_refused()
    assert sync is not None
    assert (sync.reason, sync.request_names, sync.path) == (
        NotebookRefusal.REQUEST_CONFLICT,
        ["action"],
        f"{FOLDER}/act/{ISOLATE}.ipynb",
    )


MACHINES: Json = {
    "effect": "read",
    "method": "GET",
    "path": "/machines",
    "query": {"top": "{{ page.size }}"},
    "response": {"envelope": {"list": "value", "next": "@odata.nextLink"}},
}
INVENTORY: Json = {
    "entityId": "/@knots.entity/entityId",
    "kind": "/@knots.entity/kind",
    "displayName": "/@knots.entity/displayName",
}


def _endpoint_intake(record: Json) -> Json:
    return {
        "kind": "bronze_intake",
        "capability": "detection",
        "source": "defender-endpoint",
        "outputs": ["bronze.defender-endpoint"],
        "requests": {
            "health": copy.deepcopy(HEALTH),
            "machines": {**copy.deepcopy(MACHINES), "record": record},
        },
    }


def test_a_record_mapping_is_part_of_the_declaration() -> None:
    """The same request with another record mapping conflicts (ND2); the same one is
    shared by the intake and the requests notebook."""
    shared = requests()
    declared = shared["requests"]
    assert isinstance(declared, dict)
    declared["machines"] = {**copy.deepcopy(MACHINES), "record": dict(INVENTORY)}
    files = folder_files(
        bronze_defender_endpoint=_endpoint_intake(dict(INVENTORY)),
        bronze_defender_endpoint_requests=shared,
    )
    assert folder(files).compile().refused == ()
    other = {**INVENTORY, "displayName": "/computerDnsName"}
    files = folder_files(
        bronze_defender_endpoint=_endpoint_intake(other),
        bronze_defender_endpoint_requests=shared,
    )
    result = folder(files).compile()
    assert {(r.file, r.reason, r.request_names) for r in result.refused} == {
        (f"{FOLDER}/bronze/{stem}.ipynb", NotebookRefusal.REQUEST_CONFLICT, ("machines",))
        for stem in ("bronze-defender-endpoint", REQUESTS)
    }


def test_a_write_in_a_bronze_notebook_is_refused_in_the_folder() -> None:
    meta = requests()
    declared = meta["requests"]
    assert isinstance(declared, dict)
    declared["isolate"] = copy.deepcopy(ACTION)
    result = folder(folder_files(bronze_defender_endpoint_requests=meta)).compile()
    assert {(r.path, r.reason, r.request_names) for r in result.refused} == {
        ("metadata.knots.requests.isolate.effect", NotebookRefusal.WRITE_IN_READ_MODE, ("isolate",))
    }


def test_act_notebooks_lend_their_namespace_to_the_requests_notebook() -> None:
    """``user`` is a ``directory`` and an ``entra`` kind; the source's Act notebooks say which."""
    text = manifest_text("Microsoft Defender for Endpoint", "Microsoft Entra ID").replace(
        "capabilities: [detection]\n    auth: { scheme",
        "capabilities: [detection, identity]\n    auth: { scheme",
    )
    entra: Json = {**requests(), "queryKinds": ["user"]}
    files = folder_files(bronze_defender_endpoint_requests=entra)
    files[MANIFEST_FILE] = text.encode()
    result = folder(files).compile()
    assert {r.reason for r in result.refused} == {RefusalReason.QUERY_KIND_AMBIGUOUS}
    revoke = act("entra.revoke_sessions")
    revoke["requests"] = {"action": copy.deepcopy(ACTION)}
    stem = "act-defender-endpoint-entra-revoke-sessions"
    files[file_of(stem)] = notebook(revoke)
    files[notebook_test_file(stem)] = TEST
    result = folder(files).compile()
    assert result.refused == ()
    assert result.notebooks[REQUESTS].namespaces == frozenset({"endpoint", "entra"})
    without_act = folder_files(bronze_defender_endpoint_requests=entra)
    without_act[MANIFEST_FILE] = text.encode()
    explicit = folder(without_act).compile(namespaces={"defender-endpoint": frozenset({"entra"})})
    assert explicit.refused == ()
