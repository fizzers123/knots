"""``GET /editor/access`` (NB-073's nginx guard): 200 only for who may author a notebook
(platform admins), 403 for every other role, 401 without a session, and no audit record
per call. FT-001: the 200 says whether the editor runs (``KNOTS_EDITOR``, read from the
settings), and the guard's decision does not depend on it."""

from pathlib import Path
from typing import Literal

import httpx
import pytest
from fastapi import FastAPI
from notebooks.conftest import Caller, _principal, outbox_count
from pydantic import ValidationError
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.kernel.principal import get_principal
from vibesoar_api.notebook_drafts.settings import NotebookDraftSettings, get_draft_settings
from vibesoar_contracts.enums import Role
from vibesoar_contracts.notebooks import EditorAccess


@pytest.mark.parametrize("role", [Role(value) for value in sorted(r.value for r in Role)])
async def test_only_a_platform_admin_may_use_the_editor(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession, role: Role
) -> None:
    """A call writes no audit record."""
    caller.principal = _principal(f"person-{role.value.replace('_', '-')}", (role,))
    before = await outbox_count(session)
    response = await client.get("/editor/access")
    if role is Role.PLATFORM_ADMIN:
        assert (response.status_code, response.json()) == (200, {"allowed": True, "enabled": False})
    else:
        assert response.status_code == 403, role
        assert response.json()["details"]["reason"] == "no_rule"
    assert await outbox_count(session) == before


async def test_the_demo_people(client: httpx.AsyncClient, caller: Caller) -> None:
    expected = {"admin1": 200, "admin2": 200, "pfrei": 403, "aweber": 403}
    expected |= {"sbrunner": 403, "lmeier": 403}
    for person, status in expected.items():
        caller.use(person)
        assert (await client.get("/editor/access")).status_code == status, person


async def test_without_a_session_the_answer_is_401(client: httpx.AsyncClient, app: FastAPI) -> None:
    del app.dependency_overrides[get_principal]
    response = await client.get("/editor/access")
    assert response.status_code == 401


def _editor(app: FastAPI, drafts_dir: Path, editor: Literal["off", "on"]) -> None:
    app.dependency_overrides[get_draft_settings] = lambda: NotebookDraftSettings(
        dir=drafts_dir, editor=editor
    )


@pytest.mark.parametrize("editor", ["off", "on"])
async def test_the_answer_says_whether_the_editor_runs(
    client: httpx.AsyncClient,
    caller: Caller,
    session: AsyncSession,
    app: FastAPI,
    drafts_dir: Path,
    editor: Literal["off", "on"],
) -> None:
    """FT-001: ``enabled`` is the install's switch, so the edit page never frames an editor
    that is not there; nothing is written either way."""
    _editor(app, drafts_dir, editor)
    caller.use("admin1")
    before = await outbox_count(session)
    response = await client.get("/editor/access")
    assert response.status_code == 200
    access = EditorAccess.model_validate(response.json())
    assert access.enabled is (editor == "on")
    assert response.headers["X-Knots-Editor-Person"] == "admin1"
    assert await outbox_count(session) == before


@pytest.mark.parametrize("editor", ["off", "on"])
async def test_the_switch_never_opens_the_guard(
    client: httpx.AsyncClient,
    caller: Caller,
    app: FastAPI,
    drafts_dir: Path,
    editor: Literal["off", "on"],
) -> None:
    """With the editor on or off, who may not author notebooks still gets a 403 and learns
    nothing about the switch."""
    _editor(app, drafts_dir, editor)
    for person in ("pfrei", "aweber", "sbrunner", "lmeier"):
        caller.use(person)
        response = await client.get("/editor/access")
        assert response.status_code == 403, person
        assert "enabled" not in response.json(), person


def test_the_editor_is_off_unless_switched_on(monkeypatch: pytest.MonkeyPatch) -> None:
    """``VIBESOAR_NOTEBOOK_DRAFTS_EDITOR``: off by default (the compose default of
    ``KNOTS_EDITOR``), ``on`` only when set, anything else refused."""
    monkeypatch.delenv("VIBESOAR_NOTEBOOK_DRAFTS_EDITOR", raising=False)
    assert NotebookDraftSettings(_env_file=None).editor == "off"
    monkeypatch.setenv("VIBESOAR_NOTEBOOK_DRAFTS_EDITOR", "on")
    assert NotebookDraftSettings(_env_file=None).editor == "on"
    monkeypatch.setenv("VIBESOAR_NOTEBOOK_DRAFTS_EDITOR", "maybe")
    with pytest.raises(ValidationError):
        NotebookDraftSettings(_env_file=None)
