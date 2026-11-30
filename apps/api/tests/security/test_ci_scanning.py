"""SAST, secret scanning, dependency review and SBOMs in CI (VS-040)."""

import importlib.util
import os
import re
import shutil
import subprocess
import tomllib
from pathlib import Path
from types import ModuleType
from typing import cast

import pytest
import yaml

from .conftest import REPO

SCANNERS = REPO / "apps" / "api" / "src" / "vibesoar_api" / "security" / "scanners"
SECURITY_SCRIPTS = REPO / "scripts" / "security"
PINNED = re.compile(r"^[\w./-]+:(?:v?\d+\.\d+\.\d+|\d{8}-stable)@sha256:[0-9a-f]{64}$")
FAKE_SECRET = "q8Zr3vT1" + "xLm9Kp2W" + "d5Ns7Yb4" + "Hc6Jf0Ga"
"""Built at runtime so that gitleaks does not flag this file itself."""

type Job = dict[str, object]


def _fetcher() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "fetch_semgrep_packs", SECURITY_SCRIPTS / "fetch_semgrep_packs.py"
    )
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


fetch = _fetcher()


def ci() -> dict[str, object]:
    loaded = yaml.safe_load((REPO / ".gitlab-ci.yml").read_text(encoding="utf-8"))
    assert isinstance(loaded, dict)
    return cast(dict[str, object], loaded)


def job(name: str) -> Job:
    value = ci()[name]
    assert isinstance(value, dict), name
    return cast(Job, value)


def script(name: str) -> str:
    lines = job(name)["script"]
    assert isinstance(lines, list)
    return "\n".join(str(line) for line in lines)


def image(name: str) -> str:
    value = job(name)["image"]
    if isinstance(value, dict):
        value = value["name"]
    return str(value)


@pytest.mark.parametrize(
    ("name", "repository"),
    [
        ("sast:semgrep", "semgrep/semgrep"),
        ("secrets:gitleaks", "zricethezav/gitleaks"),
        ("dast:zap", "ghcr.io/zaproxy/zaproxy"),
    ],
)
def test_scanner_images_are_pinned_by_version_and_digest(name: str, repository: str) -> None:
    pinned = image(name)
    assert pinned.startswith(repository + ":")
    assert PINNED.match(pinned), pinned


def test_semgrep_runs_python_and_typescript_rules_and_blocks() -> None:
    command = script("sast:semgrep")
    assert "python3 scripts/security/fetch_semgrep_packs.py vendor/semgrep" in command
    for config in ("python", "typescript", "react"):
        assert f"--config vendor/semgrep/{config}.yml" in command
    assert "--config apps/api/src/vibesoar_api/security/scanners/semgrep.yml" in command
    assert "--config p/" not in command, "registry packs only through the hash-pinned fetch"
    assert "--error" in command
    assert "--metrics=off" in command
    reports = job("sast:semgrep")["artifacts"]
    assert isinstance(reports, dict)
    assert reports["when"] == "always"


def test_gitleaks_scans_the_full_history_and_redacts() -> None:
    command = script("secrets:gitleaks")
    assert "gitleaks git" in command
    assert "--redact" in command
    assert "scanners/gitleaks.toml" in command
    assert "--gitleaks-ignore-path apps/api/src/vibesoar_api/security/scanners/gitleaks-ignore" in (
        command
    )
    variables = job("secrets:gitleaks")["variables"]
    assert isinstance(variables, dict)
    assert variables["GIT_DEPTH"] == "0"


@pytest.mark.parametrize(("name", "file"), [("sbom:python", "python"), ("sbom:node", "node")])
def test_every_pipeline_publishes_sboms(name: str, file: str) -> None:
    artifacts = job(name)["artifacts"]
    assert isinstance(artifacts, dict)
    path = f"reports/sbom-{file}.cdx.json"
    assert artifacts["when"] == "always"
    assert path in cast(list[str], artifacts["paths"])
    reports = artifacts["reports"]
    assert isinstance(reports, dict)
    assert reports["cyclonedx"] == [path]
    assert "$CI_PIPELINE_ID" in str(artifacts["name"])
    assert "rules" not in job(name), "SBOMs are produced for every pipeline"
    assert job(name)["needs"] == [], "SBOMs do not wait for (or fail with) the audits"


def test_dependency_review_runs_on_merge_requests() -> None:
    command = script("dependency-review")
    assert "make dependency-review" in command
    assert "py-audit" in command
    assert "merge_request_event" in str(job("dependency-review")["rules"])


def test_makefile_and_ci_run_the_same_semgrep_rules() -> None:
    makefile = (REPO / "Makefile").read_text(encoding="utf-8")
    command = script("sast:semgrep")
    for token in re.findall(r"--(?:config|exclude-rule|exclude) (\S+)", command):
        local = token.replace("apps/api/src/vibesoar_api/security/scanners", "$(SCANNERS)")
        local = local.replace("vendor/semgrep/", "$(SEMGREP_PACKS)/").replace('"', "'")
        assert local in makefile, token
    assert "--gitleaks-ignore-path $(GITLEAKS_IGNORE)" in makefile


def _make_without(tool: str, target: str) -> subprocess.CompletedProcess[str]:
    make = shutil.which("make")
    if make is None:
        pytest.skip("make is not installed")
    entries = os.environ.get("PATH", "").split(os.pathsep)
    path = os.pathsep.join(p for p in entries if not (Path(p) / tool).exists())
    return subprocess.run(  # noqa: S603 - fixed arguments
        [make, "--no-print-directory", target],
        cwd=REPO,
        env={**os.environ, "PATH": path},
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )


@pytest.mark.parametrize(("tool", "target"), [("semgrep", "sast"), ("gitleaks", "secrets")])
def test_local_targets_skip_loudly_without_the_tool(tool: str, target: str) -> None:
    result = _make_without(tool, target)
    assert result.returncode == 0, result.stderr
    assert f"SKIPPED {target}: {tool} is not installed" in result.stdout


def _allowlist_regexes() -> list[re.Pattern[str]]:
    config = tomllib.loads((SCANNERS / "gitleaks.toml").read_text(encoding="utf-8"))
    assert config["extend"]["useDefault"] is True
    patterns: list[re.Pattern[str]] = []
    for entry in config["allowlists"]:
        assert entry["targetRules"] == ["generic-api-key"], "never a global allowlist"
        assert entry["regexTarget"] == "match", "test the rule's match, not the whole line"
        assert entry["description"]
        patterns += [re.compile(r) for r in entry["regexes"]]
    return patterns


def _allowed(match: str) -> bool:
    return any(p.search(match) for p in _allowlist_regexes())


@pytest.mark.parametrize(
    "match",
    [
        'idempotencyKey": "sec-inc-48213-isolate-1"',
        'idempotencyKey: "sec-inc-48213-isolate-1"',
        "idempotency_key = 'fw-chg-48231-apply'",
        'idempotencyKey": "acc-req-27760"',
    ],
)
def test_gitleaks_allowlist_covers_ticket_shaped_idempotency_keys(match: str) -> None:
    assert _allowed(match)


@pytest.mark.parametrize(
    "match",
    [
        f'api_key = "{FAKE_SECRET}"',
        f'clientSecret: "{FAKE_SECRET}"',
        f'idempotencyKey": "{FAKE_SECRET}"',
        f'idempotencyKey": "sec-inc-48213-{FAKE_SECRET}+/=="',
        'idempotencyKey": "xyz-abc-' + '12345-isolate"',
        f'apiKey = "{FAKE_SECRET}"  idempotencyKey: "sec-inc-48213-isolate-1"',
    ],
)
def test_gitleaks_allowlist_does_not_hide_secrets(match: str) -> None:
    assert not _allowed(match)


def test_gitleaks_ignore_entries_are_fingerprints_with_reasons() -> None:
    lines = (SCANNERS / "gitleaks-ignore").read_text(encoding="utf-8").splitlines()
    fingerprint = re.compile(r"^[0-9a-f]{40}:[\w./-]+:[a-z0-9-]+:\d+$")
    entries = [line for line in lines if line and not line.startswith("#")]
    assert entries
    for entry in entries:
        assert fingerprint.match(entry), entry
        reason = lines[lines.index(entry) - 1]
        assert reason.startswith("#") or fingerprint.match(reason), f"no reason for {entry}"


def test_semgrep_project_rules_are_well_formed() -> None:
    rules = yaml.safe_load((SCANNERS / "semgrep.yml").read_text(encoding="utf-8"))["rules"]
    ids = {rule["id"] for rule in rules}
    assert ids == {
        "vibesoar-inner-html-outside-the-sanitizing-component",
        "vibesoar-sql-text-built-from-strings",
        "vibesoar-tls-verification-disabled",
    }
    for rule in rules:
        assert rule["severity"] == "ERROR"
        assert rule["languages"]
    inner_html = next(r for r in rules if r["id"].startswith("vibesoar-inner-html"))
    assert inner_html["paths"]["exclude"] == ["apps/web/src/activity/MarkdownHtml.tsx"]


@pytest.mark.skipif(shutil.which("semgrep") is None, reason="semgrep is not installed")
def test_semgrep_project_rules_fire(tmp_path: Path) -> None:
    sample = tmp_path / "bad.py"
    sample.write_text("from sqlalchemy import text\n\ndef q(n: str):\n    return text(f'{n}')\n")
    semgrep = shutil.which("semgrep")
    assert semgrep is not None
    result = subprocess.run(  # noqa: S603 - fixed arguments
        [
            semgrep,
            "scan",
            "--metrics=off",
            "--error",
            "--config",
            str(SCANNERS / "semgrep.yml"),
            str(sample),
        ],
        capture_output=True,
        text=True,
        check=False,
        timeout=300,
    )
    assert result.returncode == 1


def test_the_three_packs_are_pinned() -> None:
    packs = fetch.pinned((SECURITY_SCRIPTS / "semgrep-packs.sha256").read_text())
    assert {name for _, name in packs} == {"python", "typescript", "react"}


def test_a_pack_with_the_pinned_hash_is_written(tmp_path: Path) -> None:
    """A mirrored file with the right hash is used without any download (air gap)."""
    data = b"rules: []\n"
    urls: list[str] = []

    def fake_fetch(url: str) -> bytes:
        urls.append(url)
        return data

    paths = fetch.sync(tmp_path, [(fetch.sha256(data), "python")], fake_fetch)
    assert paths == [tmp_path / "python.yml"]
    assert paths[0].read_bytes() == data
    assert urls == ["https://semgrep.dev/c/p/python"]
    fetch.sync(tmp_path, [(fetch.sha256(data), "python")], fake_fetch)
    assert len(urls) == 1


def test_a_changed_pack_fails_and_is_not_written(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="changed upstream"):
        fetch.sync(tmp_path, [("0" * 64, "python")], lambda _: b"rules: [evil]\n")
    assert not (tmp_path / "python.yml").exists()


def test_a_tampered_mirror_is_replaced_or_refused(tmp_path: Path) -> None:
    good = b"rules: []\n"
    (tmp_path / "python.yml").write_bytes(b"rules: [tampered]\n")
    fetch.sync(tmp_path, [(fetch.sha256(good), "python")], lambda _: good)
    assert (tmp_path / "python.yml").read_bytes() == good


@pytest.mark.parametrize("line", ["abc python", "0" * 64 + " ../etc", "0" * 64])
def test_malformed_pin_lines_are_refused(line: str) -> None:
    with pytest.raises(ValueError, match="malformed"):
        fetch.pinned(line)


def test_packs_are_only_fetched_over_https() -> None:
    with pytest.raises(ValueError, match="https"):
        fetch.download("http://semgrep.dev/c/p/python")


def test_fetch_main_reports_a_mismatch(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """No network in the test: the download is replaced."""
    monkeypatch.setattr(fetch, "download", lambda _: b"something else")
    assert fetch.main(["fetch", str(tmp_path)]) == 1


def test_zap_runs_passive_rules_against_the_api_and_gates() -> None:
    command = script("dast:zap")
    assert "python -m vibesoar_api" in command
    assert "zap-api-scan.py -t http://127.0.0.1:8000/openapi.json -f openapi -S" in command
    assert "vibesoar_api.security.zapgate reports/zap-api.json" in command
    assert "scanners/zap-exceptions.toml" in command
    variables = job("dast:zap")["variables"]
    assert isinstance(variables, dict)
    assert variables["VIBESOAR_ENVIRONMENT"] == "production"
    assert "rules" not in job("dast:zap")
