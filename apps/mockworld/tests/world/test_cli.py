"""``vs-mockworld``: the console script, the admin token and the defaults."""

import json
import stat
import tomllib
from pathlib import Path

import pytest

from vibesoar_connectors_mock.remote.wire import ADMIN_TOKEN_REF, SCENARIO_TOKEN_REF
from vibesoar_mockworld.cli import main
from vibesoar_mockworld.devsecrets import ensure_admin_token, ensure_world_secrets
from vibesoar_mockworld.settings import MockWorldSettings

PYPROJECT = Path(__file__).resolve().parents[2] / "pyproject.toml"


def test_console_script_is_declared() -> None:
    project = tomllib.loads(PYPROJECT.read_text(encoding="utf-8"))["project"]
    assert project["scripts"]["vs-mockworld"] == "vibesoar_mockworld.cli:run"


def test_dev_secrets_adds_the_admin_token_once_and_keeps_the_rest(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The admin token is never in the connectors' file (LR-6)."""
    path = tmp_path / "secrets" / "dev-secrets.json"
    admin = tmp_path / "secrets" / "mock-world-admin.json"
    path.parent.mkdir()
    path.write_text(json.dumps({"tenable/api-token": "keep-me"}))

    assert main(["dev-secrets", "--file", str(path), "--admin-file", str(admin)]) == 0
    values = json.loads(path.read_text())
    token = json.loads(admin.read_text())[ADMIN_TOKEN_REF]
    scenario = values[SCENARIO_TOKEN_REF]
    assert values["tenable/api-token"] == "keep-me"
    assert ADMIN_TOKEN_REF not in values
    assert set(json.loads(admin.read_text())) == {ADMIN_TOKEN_REF}
    assert len(token) >= 40
    assert len(scenario) >= 40
    out = capsys.readouterr().out
    assert token not in out
    assert scenario not in out
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert stat.S_IMODE(admin.stat().st_mode) == 0o600

    assert not ensure_admin_token(admin)
    assert json.loads(admin.read_text())[ADMIN_TOKEN_REF] == token
    again = ensure_world_secrets(path, admin)
    assert not again.admin_added
    assert not again.scenario_added
    assert not again.admin_removed_from_connectors
    assert json.loads(path.read_text())[SCENARIO_TOKEN_REF] == scenario


def test_a_misplaced_admin_token_is_moved_out_and_rotated(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """LR-6: an older setup kept the admin token in the connectors' file, which the API,
    the worker and every scenario child read. It leaves that file and is not reused."""
    path = tmp_path / "dev-secrets.json"
    admin = tmp_path / "mock-world-admin.json"
    old = "old-admin-token-" + "z" * 30
    path.write_text(json.dumps({ADMIN_TOKEN_REF: old, "tenable/api-token": "keep-me"}))

    assert main(["dev-secrets", "--file", str(path), "--admin-file", str(admin)]) == 0
    assert "misplaced admin token was removed" in capsys.readouterr().out
    values = json.loads(path.read_text())
    assert ADMIN_TOKEN_REF not in values
    assert values["tenable/api-token"] == "keep-me"
    fresh = json.loads(admin.read_text())[ADMIN_TOKEN_REF]
    assert fresh != old
    with pytest.raises(ValueError, match="file of its own"):
        ensure_world_secrets(path, path)


def test_a_broken_file_is_refused_without_echoing_it(tmp_path: Path) -> None:
    path = tmp_path / "dev-secrets.json"
    path.write_text("{not json SECRETVALUE")
    with pytest.raises(ValueError, match="must be a JSON object") as caught:
        ensure_admin_token(path)
    assert "SECRETVALUE" not in str(caught.value)


def test_defaults_listen_on_loopback_and_read_the_shared_secrets_file(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("VIBESOAR_DEV_SECRETS_FILE", "/run/vibesoar/secrets/dev-secrets.json")
    settings = MockWorldSettings(_env_file=None)
    assert settings.host == "127.0.0.1"
    assert settings.port == 8010
    assert settings.dev_secrets_file == Path("/run/vibesoar/secrets/dev-secrets.json")
    assert settings.admin_secrets_file == Path("secrets/mock-world-admin.json")
    assert settings.admin_secrets_file != settings.dev_secrets_file
    assert settings.baseline == "demo"
