"""The deployment switch ``VIBESOAR_CONFIG_UI_EDITOR`` (CF-031): off by default; with it
off the route answers 404 and the API process cannot write the repository, because it
holds no writer and never loads the git writer's module."""

import json
import os
import subprocess
import sys
from pathlib import Path

import httpx
import pytest
from fastapi import FastAPI
from pydantic import ValidationError
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.config_editor.settings import EditorMode, EditorSettings
from vibesoar_api.config_editor.writer import STATE_KEY, EditorOn
from vibesoar_api.kernel.principal import get_principal

from .conftest import SWITCH, Caller, Repo, outbox_count

WRITER_MODULES = ("knots.repository_writer", "vibesoar_api.config_editor.local")


def _proposal(repo: Repo) -> dict[str, object]:
    repo.baseline()
    head = repo.commit("RBAC in git")
    attributes = (repo.path / "config/rbac/attributes.yaml").read_text()
    return {
        "baseCommitSha": head,
        "documents": [
            {
                "path": "config/rbac/attributes.yaml",
                "text": attributes.replace("grantedToTeams: []", "grantedToTeams: [insider-risk]"),
            }
        ],
        "commitMessage": "Grant need-to-know hr to Insider Risk (C14)",
    }


def test_the_switch_is_off_by_default(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(SWITCH, raising=False)
    assert EditorSettings(_env_file=None).ui_editor is EditorMode.OFF


@pytest.mark.parametrize("value", ["on", "true", "gitlab", "LOCAL "])
def test_an_unknown_switch_value_fails_the_start(
    monkeypatch: pytest.MonkeyPatch, value: str
) -> None:
    monkeypatch.setenv(SWITCH, value)
    with pytest.raises(ValidationError):
        EditorSettings(_env_file=None)


@pytest.mark.parametrize("person", ["admin1", "lmeier", "aweber"])
async def test_with_the_switch_off_the_route_answers_404_and_nothing_is_written(
    app_off: FastAPI,
    client_off: httpx.AsyncClient,
    session: AsyncSession,
    caller: Caller,
    repo: Repo,
    person: str,
) -> None:
    """No writer is on the app either; a fresh process loads none at all (the probe
    below)."""
    body = _proposal(repo)
    head = repo.git("rev-parse", "refs/heads/main")
    objects = repo.git("count-objects", "-v")
    before = await outbox_count(session)
    caller.use(person)
    response = await client_off.post("/config/rbac/proposals", json=body)
    assert response.status_code == 404, response.text
    assert response.json()["code"] == "not_found"
    assert repo.git("rev-parse", "refs/heads/main") == head
    assert repo.git("count-objects", "-v") == objects
    assert await outbox_count(session) == before
    assert not isinstance(getattr(app_off.state, STATE_KEY, None), EditorOn)


async def test_without_a_principal_the_switched_off_route_is_still_404(
    app_off: FastAPI, repo: Repo
) -> None:
    app_off.dependency_overrides.pop(get_principal)
    transport = httpx.ASGITransport(app=app_off)
    async with httpx.AsyncClient(transport=transport, base_url="http://test/api/v1") as client:
        response = await client.post("/config/rbac/proposals", json=_proposal(repo))
    assert response.status_code == 404, response.text


_PROBE = """
import json, sys
from fastapi.testclient import TestClient
from vibesoar_api.main import create_app
app = create_app()
client = TestClient(app)
status = client.post(
    "/api/v1/config/rbac/proposals",
    json={"baseCommitSha": "0" * 40, "documents": [], "commitMessage": "probe probe"},
).status_code
print(json.dumps({
    "status": status,
    "loaded": sorted(m for m in %r if m in sys.modules),
    "writer": hasattr(app.state, %r),
}))
"""


def _probe(tmp_path: Path, switch: str | None) -> dict[str, object]:
    """A fresh API process: what it loads and holds after start and one request."""
    env = {k: v for k, v in os.environ.items() if k != SWITCH}
    if switch is not None:
        env[SWITCH] = switch
    done = subprocess.run(  # noqa: S603 - fixed argv
        [sys.executable, "-c", _PROBE % (WRITER_MODULES, STATE_KEY)],
        capture_output=True,
        env=env,
        cwd=tmp_path,
        check=True,
        timeout=120,
    )
    found: dict[str, object] = json.loads(done.stdout.decode().strip().splitlines()[-1])
    return found


def test_a_switched_off_process_never_loads_the_git_writer(tmp_path: Path) -> None:
    """The contrast: with the switch on, the same process loads it and holds a factory."""
    off = _probe(tmp_path, None)
    assert off == {"status": 404, "loaded": [], "writer": False}
    explicit = _probe(tmp_path, "off")
    assert explicit == {"status": 404, "loaded": [], "writer": False}
    on = _probe(tmp_path, "local")
    assert on["loaded"] == sorted(WRITER_MODULES)
    assert on["writer"] is True
    assert on["status"] != 404
