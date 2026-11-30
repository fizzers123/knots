"""The pinned inputs, the image definition and the SBOM (ADR 0022 E1, E6; NFR-01, NFR-10)."""

import dataclasses
import hashlib
import json
import re
from pathlib import Path

import editor_inputs
import pytest

EDITOR = Path(__file__).resolve().parents[1]
DOCKERFILE = (EDITOR / "Dockerfile").read_text()
SETTINGS = json.loads((EDITOR / "settings.json").read_text())
ENTRYPOINT = (EDITOR / "entrypoint.sh").read_text()


def test_every_input_is_pinned_with_its_hash_and_two_weeks_old() -> None:
    inputs = editor_inputs.load()
    assert editor_inputs.too_new(inputs) == []
    assert {e.name for e in inputs.extensions} == {
        "ms-toolsai.jupyter",
        "ms-python.python",
        "anthropic.claude-code",
    }
    for pin in inputs.files:
        assert re.fullmatch(r"[0-9a-f]{64}", pin.sha256), pin.name
        assert re.fullmatch(r"\d+(\.\d+)+", pin.version), pin.name
        assert pin.version in pin.file, pin.name
        assert pin.version in pin.url, pin.name
    assert inputs.code_server.license == "MIT"
    licences = {e.name: e.license for e in inputs.extensions}
    assert licences["ms-toolsai.jupyter"] == licences["ms-python.python"] == "MIT"


def test_claude_code_is_bundled_but_off() -> None:
    """ADR 0022 E5: off until the ai-assistant switch (NB-075) turns it on. The person router
    always runs (NB-080) and gives each editor the folder without Claude Code unless the
    switch is on (``test_people.py::test_claude_code_is_loaded_only_with_the_switch_on``,
    ``test_people_without_claude.py``); the default folder holds the enabled ones only."""
    claude = {e.name: e for e in editor_inputs.load().extensions}["anthropic.claude-code"]
    assert claude.enabled is False
    assert "exec /opt/knots/venv/bin/python -I -m knots_claude.people" in ENTRYPOINT
    assert 'if e["enabled"]' in DOCKERFILE


def test_a_young_input_is_refused(tmp_path: Path) -> None:
    text = (
        (EDITOR / "inputs.toml")
        .read_text()
        .replace("published = 2026-10-23", "published = 2026-11-01")
    )
    (tmp_path / "inputs.toml").write_text(text)
    assert editor_inputs.too_new(editor_inputs.load(tmp_path / "inputs.toml")) == ["code-server"]


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ('url = "https://github.com/coder/', 'url = "https://example.com/coder/'),
        ('sha256 = "6148', 'sha256 = "x148'),
        ('file = "code-server-4.143.1', 'file = "../code-server-4.143.1'),
    ],
)
def test_a_malformed_pin_is_refused(tmp_path: Path, old: str, new: str) -> None:
    (tmp_path / "inputs.toml").write_text((EDITOR / "inputs.toml").read_text().replace(old, new, 1))
    with pytest.raises(editor_inputs.InputError):
        editor_inputs.load(tmp_path / "inputs.toml")


def _fake_inputs(tmp_path: Path) -> editor_inputs.Inputs:
    inputs = editor_inputs.load()
    files = []
    for pin in inputs.files:
        data = f"fixture {pin.name}".encode()
        (tmp_path / pin.file).write_bytes(data)
        files.append(dataclasses.replace(pin, sha256=hashlib.sha256(data).hexdigest()))
    return editor_inputs.Inputs(
        inputs.pinned, inputs.base_image, files[0], inputs.code_version, tuple(files[1:])
    )


def test_fetch_offline_takes_the_verified_cache_only(tmp_path: Path) -> None:
    inputs = _fake_inputs(tmp_path)
    assert editor_inputs.fetch(inputs, tmp_path, offline=True) == []
    (tmp_path / inputs.code_server.file).write_bytes(b"tampered")
    with pytest.raises(editor_inputs.InputError, match="--offline"):
        editor_inputs.fetch(inputs, tmp_path, offline=True)
    with pytest.raises(editor_inputs.InputError, match="SHA-256"):
        editor_inputs.verified(inputs.code_server, tmp_path)


def test_the_context_holds_verified_inputs_only(tmp_path: Path) -> None:
    vendor, wheels = tmp_path / "vendor", tmp_path / "wheels"
    vendor.mkdir()
    wheels.mkdir()
    inputs = _fake_inputs(vendor)
    for name in (
        "vibesoar_knots_sdk-0.1.0-py3-none-any.whl",
        "vibesoar_contracts-0.1.0-py3-none-any.whl",
    ):
        (wheels / name).write_bytes(b"wheel")
    target = tmp_path / "build"
    editor_inputs.context(inputs, target, vendor, wheels)
    manifest = json.loads((target / "vendor" / "manifest.json").read_text())
    assert manifest["codeServer"] == inputs.code_server.file
    assert [e["id"] for e in manifest["extensions"]] == [e.name for e in inputs.extensions]
    assert (target / "knots_editor" / "launcher.py").is_file()
    assert (target / "kernel" / "kernel.json").is_file()
    assert json.loads((target / "sbom.cdx.json").read_text())["bomFormat"] == "CycloneDX"
    (vendor / inputs.extensions[0].file).write_bytes(b"tampered")
    with pytest.raises(editor_inputs.InputError):
        editor_inputs.context(inputs, target, vendor, wheels)


def test_the_sbom_lists_every_input(tmp_path: Path) -> None:
    wheels = tmp_path
    for name in (
        "vibesoar_knots_sdk-0.1.0-py3-none-any.whl",
        "vibesoar_contracts-0.1.0-py3-none-any.whl",
    ):
        (wheels / name).write_bytes(b"wheel")
    inputs = editor_inputs.load()
    bom = editor_inputs.sbom(inputs, wheels)
    built_again = editor_inputs.sbom(inputs, wheels)
    assert bom == built_again
    assert bom["specVersion"] == "1.5"
    components = bom["components"]
    assert isinstance(components, list)
    refs = {str(c["bom-ref"]): c for c in components if isinstance(c, dict)}
    assert "code-server" in refs
    for pin in inputs.extensions:
        component = refs[f"vsix:{pin.name}"]
        assert component["version"] == pin.version
        assert component["hashes"] == [{"alg": "SHA-256", "content": pin.sha256}]
    for name, version, hashes in editor_inputs.requirements():
        assert refs[f"pypi:{name}"]["version"] == version
        assert hashes
    assert {"workspace:vibesoar_knots_sdk", "workspace:vibesoar_contracts"} <= set(refs)


def test_the_build_has_no_network_and_checks_hashes() -> None:
    build = (EDITOR / "build.sh").read_text()
    assert "docker build --quiet --network=none" in build
    assert "--require-hashes" in DOCKERFILE
    assert "--no-index" in DOCKERFILE
    assert '--install-extension "/vendor/$vsix"' in (EDITOR / "install-extensions.sh").read_text()
    for line in DOCKERFILE.splitlines():
        assert not re.search(r"\b(curl|wget|apt-get|apk)\b", line), line
    assert "EXTENSIONS_GALLERY={}" in DOCKERFILE
    image_carries_its_own_sbom = "sbom.cdx.json" in DOCKERFILE
    assert image_carries_its_own_sbom


def test_offline_settings() -> None:
    """NFR-01: no telemetry, no update check, no gallery, no experiments, no downloads.

    The code-server flags (no telemetry, no update check, no port proxy, the idle time) are
    the person router's (``test_people.py::test_the_real_command_is_confined_and_offline``):
    the entrypoint always starts the router, never one code-server for everybody (NB-080).
    """
    assert SETTINGS["telemetry.telemetryLevel"] == "off"
    assert SETTINGS["update.mode"] == "none"
    assert SETTINGS["extensions.autoUpdate"] is False
    assert SETTINGS["extensions.autoCheckUpdates"] is False
    assert SETTINGS["jupyter.widgetScriptSources"] == []
    assert SETTINGS["json.schemaDownload.enable"] is False
    assert "exec /opt/knots/venv/bin/python -I -m knots_claude.people" in ENTRYPOINT
    assert "--auth none" not in ENTRYPOINT
    assert "/opt/code-server/bin/code-server" not in ENTRYPOINT
    assert "KNOTS_EDITOR_IDLE_MINUTES:-15" in ENTRYPOINT


def test_the_only_kernel_spec() -> None:
    assert "kernels/knots-sandbox/kernel.json" in DOCKERFILE
    assert DOCKERFILE.count("share/jupyter/kernels") == 1
    excluded = SETTINGS["jupyter.kernels.excludePythonEnvironments"]
    assert "/opt/knots/venv/bin/python" in excluded


def test_the_sbom_is_built_with_the_others() -> None:
    """NFR-10: ``make sbom`` and the CI job ``sbom:editor`` write the editor's SBOM."""
    root = EDITOR.parents[1]
    makefile = (root / "Makefile").read_text()
    assert re.search(r"^sbom: .*\beditor-sbom\b", makefile, re.MULTILINE)
    assert "editor_inputs.py sbom $(REPORTS)/sbom-editor.cdx.json" in makefile
    ci = (root / ".gitlab-ci.yml").read_text()
    job = ci.split("\nsbom:editor:\n", 1)[1].split("\n\n", 1)[0]
    assert "editor_inputs.py sbom reports/sbom-editor.cdx.json" in job
    assert "cyclonedx: [reports/sbom-editor.cdx.json]" in job


def _tree(root: Path, files: dict[str, bytes]) -> None:
    for name, data in files.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_bytes(data)


def _plan(files: dict[str, bytes]) -> editor_inputs.Rewrite:
    planned = {}
    for name, data in files.items():
        patched = data.replace(b"vscode-cdn.net", b"knots.invalid")
        planned[name] = (data.count(b"vscode-cdn.net"), hashlib.sha256(patched).hexdigest())
    return editor_inputs.Rewrite("vscode-cdn.net", "knots.invalid", planned)


def test_the_rewrite_is_exactly_the_recorded_one(tmp_path: Path) -> None:
    files = {
        "out/workbench.js": b'var d="vscode-cdn.net",r=`vscode-resource.${d}`;',
        "out/server.js": b"frame-src 'self' https://*.vscode-cdn.net; x.vscode-cdn.net",
    }
    _tree(tmp_path, {**files, "other.js": b"nothing to do"})
    done = editor_inputs.rewrite(tmp_path, _plan(files))
    assert set(done) == set(files)
    for name in files:
        data = (tmp_path / name).read_bytes()
        assert b"vscode-cdn.net" not in data
        assert b"knots.invalid" in data


@pytest.mark.parametrize(
    "change",
    ["count", "hash", "extra", "missing"],
)
def test_a_rewrite_that_differs_fails_the_build(tmp_path: Path, change: str) -> None:
    files = {"a.js": b"vscode-cdn.net vscode-cdn.net", "b.js": b"https://*.vscode-cdn.net"}
    plan = _plan(files)
    tree = dict(files)
    if change == "count":
        tree["a.js"] = b"vscode-cdn.net"
    elif change == "hash":
        tree["a.js"] = b"vscode-cdn.net vscode-cdn.net!"
    elif change == "extra":
        tree["c.js"] = b"vscode-cdn.net"
    else:
        del tree["b.js"]
    _tree(tmp_path, tree)
    with pytest.raises(editor_inputs.InputError):
        editor_inputs.rewrite(tmp_path, plan)


def test_the_recorded_rewrite_names_a_non_routable_host() -> None:
    plan = editor_inputs.load_rewrite()
    assert (plan.source, plan.target) == ("vscode-cdn.net", "knots.invalid")
    raw = json.loads((EDITOR / "code-server-patch.json").read_text())
    assert raw["codeServer"] == editor_inputs.load().code_server.version
    assert "lib/vscode/out/vs/code/browser/workbench/workbench.js" in plan.files
    assert "lib/vscode/out/server-main.js" in plan.files


TARBALL = EDITOR.parents[1] / "vendor" / "editor"


@pytest.mark.skipif(
    not (TARBALL / editor_inputs.load().code_server.file).is_file(),
    reason="needs the vendored code-server (editor_inputs.py fetch)",
)
def test_the_pinned_code_server_is_rewritten_completely(tmp_path: Path) -> None:
    """On the verified tarball: the recorded rewrite applies, and nothing of code-server
    names vscode-cdn.net afterwards. The Microsoft hosts the served workbench still
    names are documentation links and telemetry endpoints that the settings switch off
    and the internal network cannot reach (listed in the NB-073 report). The workbench
    builds the resource host from two parts, so the joined name never appears."""
    import tarfile

    pin = editor_inputs.load().code_server
    with tarfile.open(editor_inputs.verified(pin, TARBALL)) as archive:
        archive.extractall(tmp_path, filter="data")
    root = next(tmp_path.iterdir())
    editor_inputs.rewrite(root, editor_inputs.load_rewrite())
    assert not editor_inputs._containing(root, b"vscode-cdn.net")
    workbench = (root / "lib/vscode/out/vs/code/browser/workbench/workbench.js").read_bytes()
    assert b"vscode-resource.knots.invalid" not in workbench
    assert b'="knots.invalid",' in workbench
