"""CF-011: ``python -m vibesoar_policy.config check`` (``make config-test``)."""

import json
from pathlib import Path

import pytest
from config_helpers import GP_009, changed

from vibesoar_policy.config.__main__ import main
from vibesoar_policy.config.compiler import baseline_documents

SINGLE_POLICY_SOURCE = True
"""Each run sweeps its policy itself: once is enough."""

GOLDEN = Path(__file__).parent / "golden" / "policy-2026-11.json"
SUITES = Path(__file__).parent / "config_suites"


def _reports(capsys: pytest.CaptureFixture[str]) -> list[dict[str, object]]:
    return [json.loads(line) for line in capsys.readouterr().out.splitlines()]


def _domain(tmp_path: Path, roles: bytes | None = None) -> Path:
    folder = tmp_path / "config" / "rbac"
    (folder / "tests").mkdir(parents=True)
    for name, raw in baseline_documents().items():
        (folder / f"{name}.yaml").write_bytes(roles if name == "roles" and roles else raw)
    for suite in SUITES.glob("*.yaml"):
        (folder / "tests" / suite.name).write_bytes(suite.read_bytes())
    return folder


def test_the_check_passes_on_the_baseline(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["check", "--golden", str(GOLDEN), "--suites", str(SUITES)]) == 0
    reports = _reports(capsys)
    assert [r["check"] for r in reports][:2] == ["baseline:compile", "baseline:guardrail-sweep"]
    assert all(r["passed"] for r in reports)
    assert reports[0]["goldenEqual"] is True


def test_the_check_fails_on_another_golden(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    other = tmp_path / "golden.json"
    other.write_text("{}\n", encoding="utf-8")
    assert main(["check", "--golden", str(other)]) == 1
    assert _reports(capsys)[0]["goldenEqual"] is False


def test_a_domain_folder_is_compiled_swept_and_tested(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    assert main(["check", "--domain", str(_domain(tmp_path))]) == 0
    assert all(r["passed"] for r in _reports(capsys))


def test_a_domain_without_gp_009_fails_with_named_cases(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    roles = changed("roles", GP_009, "")["roles"]
    assert main(["check", "--domain", str(_domain(tmp_path, roles))]) == 1
    suite = next(r for r in _reports(capsys) if str(r["check"]).endswith(":access-suite"))
    failed = suite["failedCases"]
    assert isinstance(failed, list)
    assert "l1-reads-any-fw-request" in {case["caseId"] for case in failed}


def test_a_refused_domain_reports_paths_only(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    roles = baseline_documents()["roles"].replace(
        b"      platform.read: global\n",
        b"      platform.read: global\n      ticket.read: global\n",
    )
    folder = _domain(tmp_path, roles)
    assert main(["check", "--domain", str(folder)]) == 1
    compile_report = next(r for r in _reports(capsys) if r["check"] == f"{folder}:compile")
    assert compile_report["refusals"] == [
        {
            "path": "roles.platform_admin.actions.ticket.read",
            "reason": "business_data_for_admin",
            "guardrail": "G6",
        }
    ]
