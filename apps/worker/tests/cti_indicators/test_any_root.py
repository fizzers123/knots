"""AN-038: ``taxii-cti`` for any TAXII 2.1 API root. The root-relative version
(``content-versions/detection-taxii-cti-any-root/``: empty base paths, the read collection
``{{ instance.readCollections | segment }}``) passes every notebook check of its deploy to
TEST against the mock world's OpenCTI-like tenant (``ROOT_ENDPOINTS``): the unit tests,
replay, the TEST pipeline, error mapping and its scenarios. TEST of a version with its own
base paths is unchanged, and version 1 and demo version 2 stay byte for byte. Synthetic
data only; the in-process mock world, no network."""

import hashlib
import shutil
from datetime import UTC, datetime
from pathlib import Path
from typing import Final

import pytest
from knots.sandbox import landlock_abi

from vibesoar_connector_sdk import ConnectorError
from vibesoar_connector_sdk.broker import ConnectorInstance, EgressPolicy, RequestBroker
from vibesoar_connector_sdk.http import HttpPolicy, HttpTransport
from vibesoar_connector_sdk.plan import CompiledDefinition
from vibesoar_connectors_mock.taxii import OPENCTI, collection_id, root_endpoint
from vibesoar_worker.connectors import replay
from vibesoar_worker.notebooks.checks import CheckSettings, check_notebook
from vibesoar_worker.notebooks.folder import NotebookUnderTest, working_tree

ROOT: Final = Path(__file__).resolve().parents[4]
VERSION: Final = ROOT / "content-versions" / "detection-taxii-cti-any-root"
DETECTION: Final = ROOT / "capabilities" / "detection"
STEMS: Final = ("bronze-taxii-cti", "bronze-taxii-cti-requests")
SHIPPED: Final = {
    "capabilities/detection/capability.yaml": (
        "e5af0fe997877323f03beb343ae611a36208dfab0cec5c01fa4d588251a88bea"
    ),
    "capabilities/detection/bronze/bronze-taxii-cti.ipynb": (
        "90994d74ebbff17ed0049f921ac09ee7b2c28ecf13dba21abbf36d3d5952b858"
    ),
    "capabilities/detection/bronze/bronze-taxii-cti-requests.ipynb": (
        "c2d7137bb16d95a24691c579cdea73de8aa1c2bf46de9de0d116a41c129e4668"
    ),
    "capabilities/detection/silver/silver-taxii-cti.ipynb": (
        "90d75b7ed2dd8ac94f87f0226640c048935502fc5edfa30f6807fca6df0eb4f5"
    ),
    "connectors/taxii-cti/connector.yaml": (
        "644f468259e454cb863ffb61bfc47d88c53bf88d34cacff63f2756370b5aa458"
    ),
    "connectors/taxii-cti-publish/connector.yaml": (
        "748221f12d9e78b3b0d79ca141f1dfb97e53adf5aeaa039f9d8b8a6d9bf3ee03"
    ),
    "config/connectors/instances.yaml": (
        "124a3716e43f3c9f4999d0f62ff1402e7cfb27f0ea2e9aee1ed067454cffbec7"
    ),
    "config/connectors/demo-v2/instances.yaml": (
        "e8984088dd7abbcf1c9d705708f6dc05bdea0d8f9cfe21da61d381353fcc0cb9"
    ),
}
"""Version 1 and demo version 2 as main 729b820e ships them (AN-032 to AN-034), with the
comments of the Bronze requests and Silver notebooks rewritten as names (AN-082). The
Silver notebook's hash moved with AN-090 (AN-R7 nested sets, AN-R8 granular markings) and
AN-082 (names, no comments): it reads the same requests, so the root-relative version is
unaffected."""


def _sandbox() -> bool:
    try:
        return landlock_abi() >= 6
    except OSError:
        return False


needs_sandbox = pytest.mark.skipif(not _sandbox(), reason="the notebook checks need the sandbox")


def overlaid(tmp_path: Path) -> Path:
    """``capabilities/`` as knots-test holds it after the version is committed: the shipped
    detection folder with the version's files in their places."""
    root = tmp_path / "capabilities"
    shutil.copytree(DETECTION, root / "detection")
    for path in VERSION.rglob("*"):
        if path.is_file() and path.name != "README.md":
            target = root / "detection" / path.relative_to(VERSION)
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(path, target)
    return root


def notebooks(root: Path) -> dict[str, NotebookUnderTest]:
    found, refused = working_tree(root)
    assert refused == []
    return {n.stem: n for n in found if n.stem in STEMS}


def compiled_of(notebook: NotebookUnderTest) -> CompiledDefinition:
    compiled = notebook.compiled
    assert compiled is not None
    return compiled


def test_version_1_and_demo_version_2_stay_byte_for_byte() -> None:
    for name, digest in SHIPPED.items():
        assert hashlib.sha256((ROOT / name).read_bytes()).hexdigest() == digest, name


def test_the_version_changes_only_the_base_paths_and_the_read_collection(tmp_path: Path) -> None:
    found = notebooks(overlaid(tmp_path))
    shipped = notebooks(DETECTION.parent)
    for stem in STEMS:
        new, old = compiled_of(found[stem]), compiled_of(shipped[stem])
        assert replay.root_relative(new)
        assert not replay.root_relative(old)
        assert set(new.requests) == set(old.requests)
        for name, request in new.requests.items():
            was = old.requests[name]
            if name == "feed":
                assert request.path.source() == (
                    "/collections/{{ instance.readCollections | segment }}/objects/"
                )
                assert request.model_copy(update={"path": was.path}) == was
            else:
                assert request == was, name


def test_broker_for_a_version_with_its_own_base_paths_is_unchanged() -> None:
    [shipped] = [n for s, n in notebooks(DETECTION.parent).items() if s == "bronze-taxii-cti"]
    compiled = compiled_of(shipped)
    assert replay.mock_endpoint(compiled) is None
    broker = replay.broker_for(compiled, replay.MemorySecrets({}), None, tenant="t-x")
    assert broker.base_url == replay.WORLD_URL.rstrip("/")


def test_broker_for_a_root_relative_version_takes_the_mocks_endpoint(tmp_path: Path) -> None:
    compiled = compiled_of(notebooks(overlaid(tmp_path))["bronze-taxii-cti"])
    endpoint = replay.mock_endpoint(compiled)
    assert endpoint is not None
    assert endpoint == root_endpoint("taxii-cti")
    assert endpoint.path == "/taxii/opencti/taxii2/root" == OPENCTI.api_root.rstrip("/")
    assert dict(endpoint.attributes) == {"readCollections": collection_id("opencti", "knots-cti")}
    broker = replay.broker_for(compiled, replay.MemorySecrets({}), None, tenant="t-x")
    assert broker.base_url == replay.WORLD_URL.rstrip("/") + "/taxii/opencti/taxii2/root"
    assert replay.example_query("taxii-cti", "objects", compiled=compiled) == {
        "collectionId": collection_id("opencti", "knots-cti")
    }
    assert replay.example_query("taxii-cti", "objects") == {
        "collectionId": collection_id("standard", "knots-cti")
    }


async def test_a_root_relative_version_at_a_url_without_the_api_root_reads_nothing(
    tmp_path: Path,
) -> None:
    """Harmless: an instance whose URL lacks the API root (here the mock world's bare
    deployment URL) gets refusals only, from its own host; nothing is read and nothing else
    is reached (egress is the instance's host, CG2)."""
    compiled = compiled_of(notebooks(overlaid(tmp_path))["bronze-taxii-cti"])
    transport, secrets = replay.replay_world([compiled.id])
    instance = ConnectorInstance(
        connector_id=compiled.id,
        base_url=replay.WORLD_URL,
        attributes={"tenant": "prod", "readCollections": collection_id("opencti", "knots-cti")},
        secret_refs={"api-token": "taxii-cti/api-token"},
    )
    http = HttpTransport(
        replay.WORLD_URL,
        secrets,
        service="mock-world",
        policy=HttpPolicy(max_retries=0),
        transport=transport,
        egress=EgressPolicy([replay.WORLD_HOST]),
    )
    broker = RequestBroker(instance, compiled, secrets, http, proven=replay.proven_names(compiled))
    source = replay.connector_for(broker, "source")
    with pytest.raises(ConnectorError):
        await source.fetch_events(datetime(2026, 1, 1, tzinfo=UTC))
    with pytest.raises(ConnectorError):
        await source.health()


@needs_sandbox
async def test_the_root_relative_version_passes_its_test_against_the_opencti_like_tenant(
    tmp_path: Path,
) -> None:
    root = overlaid(tmp_path)
    for stem, notebook in sorted(notebooks(root).items()):
        report = await check_notebook(notebook, CheckSettings(scenario_server=None, root=root))
        failed = [(c.name, c.summary, c.lines[:5]) for c in report.checks if not c.passed]
        assert report.passed, (stem, failed)
        names = {c.name for c in report.checks}
        assert {"unit_test", "replay", "test_run", "error_mapping"} <= names, stem
        assert any(name.startswith("scenario:") for name in names), stem
