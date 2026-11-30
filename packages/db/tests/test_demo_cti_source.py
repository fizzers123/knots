"""The homelab's CTI source in the demo reset (AN-039): ``scripts/demo_config.py`` and
``scripts/demo_capabilities.py`` with and without ``KNOTS_CTI_*``.

Without the settings the reset's plan (the committed files, the commit SHAs and messages,
the demo changes it stages) is the one before AN-039, byte for byte. With them, demo
version 2 of ``connectors`` is generated from the shipped one: the ``taxii-cti`` block
replaced by the external instance, ``taxii-cti-publish`` removed, every other block and
document the shipped one byte for byte; it compiles with every guardrail of the domain; and
the root-relative notebooks are one more commit over ``capabilities/detection/``. Fictional
values only (``cti.knots-test.example``); no network."""

import hashlib
import importlib.util
import os
import subprocess
import sys
from pathlib import Path
from types import ModuleType

import pytest

from vibesoar_contracts.config import ConfigDomainId
from vibesoar_policy.config.connectors.compiler import compile_connectors

ROOT = Path(__file__).resolve().parents[3]
CONFIG = ROOT / "config"
SHIPPED_V2 = CONFIG / "connectors" / "demo-v2" / "instances.yaml"
VERSION = ROOT / "content-versions" / "detection-taxii-cti-any-root"
URL = "https://cti.knots-test.example:9443/taxii2/root/"
COLLECTION = "11111111-2222-4333-8444-555555555555"
INSTANCE = "cti-opencti"
SET = {
    "KNOTS_CTI_TAXII_URL": URL,
    "KNOTS_CTI_READ_COLLECTION": COLLECTION,
    "KNOTS_CTI_INSTANCE_ID": INSTANCE,
}
UNSET_KEYS = (*SET, "KNOTS_CTI_TOKEN_FILE")


def _load(name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def demo_config() -> ModuleType:
    return _load("demo_config")


@pytest.fixture(scope="module")
def demo_capabilities() -> ModuleType:
    return _load("demo_capabilities")


@pytest.fixture(autouse=True)
def _no_cti(monkeypatch: pytest.MonkeyPatch) -> None:
    for key in UNSET_KEYS:
        monkeypatch.delenv(key, raising=False)


def _git(repo: Path, *args: str) -> str:
    done = subprocess.run(  # noqa: S603 - fixed argv
        ["git", "-C", str(repo), *args],  # noqa: S607 - git from PATH
        capture_output=True,
        text=True,
        check=True,
        env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "GIT_CONFIG_NOSYSTEM": "1"},
    )
    return done.stdout.strip()


def _history(repo: Path) -> list[tuple[str, str]]:
    """Every commit of the repository as (SHA, subject), oldest first."""
    lines = _git(repo, "log", "--reverse", "--format=%H %s").splitlines()
    return [(line[:40], line[41:]) for line in lines]


def _tree(repo: Path) -> dict[str, str]:
    """Every file at HEAD with its blob id."""
    out = _git(repo, "ls-tree", "-r", "HEAD")
    return {line.split("\t")[1]: line.split()[2] for line in out.splitlines()}


def _source(demo_config: ModuleType) -> object:
    source = demo_config.cti_source(SET)
    assert source is not None
    return source


def test_unset_or_empty_settings_are_no_cti_source(
    demo_config: ModuleType, demo_capabilities: ModuleType
) -> None:
    """The plan is the one before AN-039: without a source, the demo changes are the
    module's own, the same objects."""
    assert demo_config.cti_source() is None
    assert demo_config.cti_source(dict.fromkeys(UNSET_KEYS, "")) is None
    assert demo_config.cti_source(dict.fromkeys(UNSET_KEYS, " ")) is None
    assert demo_capabilities.cti_source_set() is False
    assert demo_capabilities.cti_source_set(dict.fromkeys(UNSET_KEYS, "")) is False
    assert demo_config.v2_changes(None) is demo_config.V2_CHANGES


def test_unset_the_config_commits_are_byte_for_byte_the_same(
    demo_config: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The plan of the step config: the commits (SHA and message), the files and the
    staged changes, as the code path before AN-039 makes them (no argument), and with the
    homelab env file's empty settings."""
    before = tmp_path / "before"
    demo_config.ensure_repository(before)
    demo_config.commit_content(before, CONFIG)
    for key in UNSET_KEYS:
        monkeypatch.setenv(key, "")
    after = tmp_path / "after"
    demo_config.ensure_repository(after)
    demo_config.commit_content(after, CONFIG, demo_config.cti_source())
    assert _history(after) == _history(before)
    assert _tree(after) == _tree(before)
    shipped = SHIPPED_V2.read_text(encoding="utf-8")
    assert shipped.strip() == _git(after, "show", "HEAD:config/connectors/instances.yaml")
    messages = [m for _, m in _history(after)]
    assert demo_config.V2_CHANGES[ConfigDomainId.CONNECTORS].message in messages
    assert not [m for m in messages if "homelab" in m]


def test_unset_the_capabilities_commit_is_the_baseline_alone(
    demo_capabilities: ModuleType, tmp_path: Path
) -> None:
    """Without the source the step capabilities commits ``capabilities/`` only; the
    root-relative notebooks are a commit of their own, only with the source, and only once."""
    shipped = demo_capabilities.folder_files(ROOT / "capabilities")
    repo = tmp_path / "repo"
    demo_capabilities.build_repository(repo)
    demo_capabilities.commit_content(repo, shipped)
    baseline = _history(repo)
    assert [m for _, m in baseline] == [demo_capabilities.BASELINE_MESSAGE]
    assert demo_capabilities.commit_cti(repo) is not None
    assert _history(repo)[:1] == baseline
    assert [m for _, m in _history(repo)][1:] == [demo_capabilities.CTI_MESSAGE]
    assert demo_capabilities.commit_cti(repo) is None


def test_the_external_variant_replaces_one_block_and_removes_the_publisher(
    demo_config: ModuleType,
) -> None:
    """Every other block stays byte for byte. The variant is generated from the shipped
    file, never a second copy, so the shipped one is unchanged."""
    shipped = SHIPPED_V2.read_text(encoding="utf-8")
    variant = demo_config.external_instances(shipped, _source(demo_config))
    head, blocks = demo_config._blocks(shipped)
    new_head, new_blocks = demo_config._blocks(variant)
    assert new_head == head
    old = dict(blocks)
    new = dict(new_blocks)
    assert "taxii-cti-publish" not in new
    assert set(old) - set(new) == {"taxii-cti-publish"}
    for name, body in new.items():
        if name != "taxii-cti":
            assert body == old[name], name
    assert [n for n, _ in new_blocks] == [n for n, _ in blocks if n != "taxii-cti-publish"]
    assert SHIPPED_V2.read_text(encoding="utf-8") == shipped


def test_the_external_instance_compiles_with_no_con_refusal(demo_config: ModuleType) -> None:
    """The other documents and instances are demo version 2's."""
    documents = demo_config.v2_documents(CONFIG, ConfigDomainId.CONNECTORS, _source(demo_config))
    compiled = compile_connectors(documents)
    instance = compiled.instances["taxii-cti"]
    assert instance.endpoint.url == "https://cti.knots-test.example:9443/taxii2/root"
    assert dict(instance.secret_refs) == {"api-token": f"taxii-cti/{INSTANCE}/api-token"}
    assert "taxii-cti/api-token" not in documents["instances"].decode()
    attributes = dict(instance.attributes)
    assert attributes == {
        "instanceId": INSTANCE,
        "readCollections": COLLECTION,
        "advisoryCollections": COLLECTION,
        "defaultClassification": "confidential",
    }
    assert "taxii-cti-publish" not in compiled.instances
    shipped = demo_config.v2_documents(CONFIG, ConfigDomainId.CONNECTORS)
    assert documents["providers"] == shipped["providers"]
    plain = compile_connectors(shipped)
    for cid, other in compiled.instances.items():
        if cid != "taxii-cti":
            assert other == plain.instances[cid], cid


def test_the_config_plan_differs_only_in_the_connectors_commit(
    demo_config: ModuleType, tmp_path: Path
) -> None:
    """Every commit before the connectors commit is the same."""
    plain = tmp_path / "plain"
    demo_config.ensure_repository(plain)
    demo_config.commit_content(plain, CONFIG)
    homelab = tmp_path / "homelab"
    demo_config.ensure_repository(homelab)
    demo_config.commit_content(homelab, CONFIG, _source(demo_config))
    before, after = _history(plain), _history(homelab)
    assert len(before) == len(after)
    connectors = demo_config.V2_CHANGES[ConfigDomainId.CONNECTORS].message
    at = [m for _, m in before].index(connectors)
    assert after[:at] == before[:at]
    assert after[at][1] == (
        "config/connectors: the taxii-cti instance cti-opencti at cti.knots-test.example "
        "(demo version 2, the homelab's CTI source)"
    )
    assert [m for _, m in after[at + 1 :]] == [m for _, m in before[at + 1 :]]
    a, b = _tree(plain), _tree(homelab)
    assert {p for p in a if a[p] != b.get(p)} == {"config/connectors/instances.yaml"}
    assert set(a) == set(b)
    assert (
        demo_config.v2_commit(homelab, ConfigDomainId.CONNECTORS, _source(demo_config))
        == (after[at][0])
    )


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("KNOTS_CTI_TAXII_URL", "http://cti.knots-test.example:9443/taxii2/root/"),
        ("KNOTS_CTI_TAXII_URL", "https://cti.knots-test.example:9443/taxii2/root"),
        ("KNOTS_CTI_TAXII_URL", "https://cti.knots-test.example:9443/"),
        ("KNOTS_CTI_TAXII_URL", "https://user@cti.knots-test.example/taxii2/root/"),
        ("KNOTS_CTI_TAXII_URL", "https://cti.knots-test.example/taxii2/../root/"),
        ("KNOTS_CTI_READ_COLLECTION", "a/b"),
        ("KNOTS_CTI_READ_COLLECTION", ".."),
        ("KNOTS_CTI_READ_COLLECTION", "a,b"),
        ("KNOTS_CTI_INSTANCE_ID", "cti-mock"),
        ("KNOTS_CTI_INSTANCE_ID", "CTI"),
        ("KNOTS_CTI_INSTANCE_ID", "x"),
    ],
)
def test_the_reset_refuses_what_init_refuses(demo_config: ModuleType, key: str, value: str) -> None:
    with pytest.raises(demo_config.SetupError):
        demo_config.cti_source({**SET, key: value})


@pytest.mark.parametrize("missing", list(SET))
def test_a_partial_source_refuses_the_reset(
    demo_config: ModuleType, demo_capabilities: ModuleType, missing: str
) -> None:
    partial = {k: v for k, v in SET.items() if k != missing}
    with pytest.raises(demo_config.SetupError, match=missing):
        demo_config.cti_source(partial)
    with pytest.raises(demo_capabilities.SetupError, match=missing):
        demo_capabilities.cti_source_set(partial)


def test_a_refused_instance_is_never_committed(demo_config: ModuleType, tmp_path: Path) -> None:
    """The guardrails run before the commit: an instance id that names another connector
    would make the reference ``foreign`` (CON1)."""
    source = demo_config.CtiSource(URL, COLLECTION, "fortigate")
    repo = tmp_path / "repo"
    demo_config.ensure_repository(repo)
    with pytest.raises(demo_config.SetupError, match="secret_reference_not_own"):
        demo_config.commit_content(repo, CONFIG, source)
    assert not [m for _, m in _history(repo) if "taxii-cti instance" in m]
    assert _git(repo, "show", "HEAD:config/connectors/instances.yaml") == (
        (CONFIG / "connectors" / "instances.yaml").read_text(encoding="utf-8").strip()
    )


def test_the_root_relative_files_are_the_versions_own(
    demo_capabilities: ModuleType, tmp_path: Path
) -> None:
    """The hashes demo_config waits for are the files the commit carries."""
    repo = tmp_path / "repo"
    demo_capabilities.build_repository(repo)
    demo_capabilities.commit_content(repo, demo_capabilities.folder_files(ROOT / "capabilities"))
    files = demo_capabilities.cti_files(repo)
    expected = {
        f"capabilities/detection/{p.relative_to(VERSION).as_posix()}": p.read_bytes()
        for p in VERSION.rglob("*")
        if p.is_file() and p.name != "README.md"
    }
    assert files == expected
    demo_capabilities.commit_cti(repo)
    changed = _git(repo, "diff", "--name-only", "HEAD~1", "HEAD").splitlines()
    assert sorted(changed) == sorted(expected)
    assert "capabilities/detection/README.md" not in changed
    config = _load("demo_config")
    for cid, name in config.CTI_NOTEBOOKS.items():
        path = repo / "capabilities" / "detection" / name
        assert (
            hashlib.sha256(path.read_bytes()).hexdigest()
            == hashlib.sha256((VERSION / name).read_bytes()).hexdigest()
        ), cid
