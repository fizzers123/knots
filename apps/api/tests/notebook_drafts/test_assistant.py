"""Claude in the editor (NB-075, ADR 0022 E5): the ``ai-assistant`` switch as the drafts
show it, "Claude assisted" on a version for its reviewers, the person the guard names to
the editor, the session audit with counts only, and the leaver's tombstone.

No token and no prompt text reaches KNOTS: a session report with any field beyond the
counts is refused whole, and the outbox, the audit payloads and the API's log are searched
for the marker text a report tried to smuggle in."""

import json
import logging
from collections.abc import Iterator
from pathlib import Path
from typing import Final

import httpx
import pytest
from fastapi import FastAPI
from notebooks.conftest import Caller, outbox_count, outbox_since
from notebooks.content import INTAKE, intake, notebook
from notebooks.helpers import detail, registered, sync, to_prod
from notebooks.helpers import nb as notebook_url
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.notebook_drafts import assistant
from vibesoar_api.notebook_drafts.editor_access import PERSON_HEADER
from vibesoar_api.notebook_drafts.settings import NotebookDraftSettings, get_draft_settings
from vibesoar_connector_sdk.content.layout import file_of
from vibesoar_db.models import OutboxEvent

from .drafts import Json, current, only_version, open_draft, save, submit

MARKER: Final = "PROMPT-TEXT-MARKER-7f3a"
"""What a person typed, or a token: it must never appear anywhere KNOTS keeps."""
SESSION: Final = "4f6c1a2e-0b7d-4c55-9f00-1234567890ab"


@pytest.fixture(autouse=True)
def _fresh_scans() -> Iterator[None]:
    assistant.forget_scans()
    yield
    assistant.forget_scans()


def _settings(app: FastAPI, drafts_dir: Path, **values: object) -> None:
    settings = NotebookDraftSettings.model_validate({"dir": drafts_dir, **values})
    app.dependency_overrides[get_draft_settings] = lambda: settings


@pytest.mark.parametrize(
    ("values", "expected"),
    [
        ({}, {"enabled": False, "offReason": "switched_off", "organisationRestricted": False}),
        (
            {"ai_egress": True},
            {"enabled": False, "offReason": "switched_off", "organisationRestricted": False},
        ),
        (
            {"ai_assistant": "on"},
            {"enabled": False, "offReason": "no_egress", "organisationRestricted": False},
        ),
        (
            {"ai_assistant": "on", "ai_egress": True, "ai_organisation_restricted": True},
            {"enabled": True, "organisationRestricted": True},
        ),
    ],
    ids=["default", "egress-only", "air-gapped", "on"],
)
async def test_the_draft_says_whether_claude_is_on_and_why_not(
    client: httpx.AsyncClient,
    app: FastAPI,
    drafts_dir: Path,
    values: dict[str, object],
    expected: Json,
) -> None:
    _settings(app, drafts_dir, **values)
    view = await open_draft(client, INTAKE)
    shown = view["assistant"]
    assert isinstance(shown, dict)
    assert {k: v for k, v in shown.items() if v is not None} == expected
    assert MARKER not in json.dumps(view)


@pytest.mark.parametrize("assisted", [False, True], ids=["unassisted", "claude-assisted"])
async def test_a_reviewer_sees_claude_assisted_on_the_version(
    client: httpx.AsyncClient,
    session: AsyncSession,
    caller: Caller,
    drafts_dir: Path,
    legacy: list[str],
    assisted: bool,
) -> None:
    """The version's ``assistedBy`` comes from its commit's ``Assisted-by:`` trailer, on the
    notebook, the version detail and the evidence, for the promoter and the auditor.

    The shipped version has no ``assistedBy``."""
    [first] = registered(await sync(client), INTAKE)
    await to_prod(client, session, caller, INTAKE, number=first)
    caller.use("admin1")
    view = await open_draft(client, INTAKE)
    save(drafts_dir, view, file_of(INTAKE), notebook(intake(), markdown="# Assisted\n"))
    shown = await current(client, INTAKE, "admin1")
    response = await submit(client, INTAKE, shown, assisted=assisted)
    assert response.status_code == 200, response.text
    _, number, _ = only_version(response.json())
    expected = ["claude"] if assisted else []
    second_platform_admin_and_internal_audit = ("admin2", "aweber")
    for person in second_platform_admin_and_internal_audit:
        caller.use(person)
        page = await client.get(notebook_url(INTAKE))
        assert page.status_code == 200, page.text
        versions = {v["version"]: v for v in page.json()["versions"]}
        assert versions[number]["assistedBy"] == expected, person
        assert versions[first]["assistedBy"] == [], person
        assert (await detail(client, INTAKE, number))["assistedBy"] == expected, person
    caller.use("aweber")
    evidence = await client.get(f"{notebook_url(INTAKE)}/versions/{number}/evidence")
    assert evidence.status_code == 200, evidence.text
    assert evidence.json()["version"]["assistedBy"] == expected


async def test_the_guard_names_the_person_to_the_editor_only_on_200(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    caller.use("admin1")
    allowed = await client.get("/editor/access")
    assert allowed.status_code == 200
    assert allowed.headers[PERSON_HEADER] == "admin1"
    caller.use("pfrei")
    refused = await client.get("/editor/access")
    assert refused.status_code == 403
    assert PERSON_HEADER not in refused.headers


def _spool(drafts_dir: Path, user: str = "admin1") -> Path:
    folder = drafts_dir / user / ".assistant"
    folder.mkdir(parents=True, exist_ok=True)
    return folder


def _report(folder: Path, kind: str, body: Json, session_id: str = SESSION) -> Path:
    path = folder / f"{session_id}.{kind}.json"
    path.write_text(json.dumps({"schema": 1, "sessionId": session_id, "kind": kind, **body}))
    return path


START: Final[Json] = {"at": "2026-11-08T09:00:00+01:00", "source": "startup"}
END: Final[Json] = {
    "at": "2026-11-08T09:40:00+01:00",
    "reason": "other",
    "prompts": 7,
    "acceptedEdits": 3,
}


def _counts(event: OutboxEvent) -> Json:
    """The payload without what every event carries (the active policy's version)."""
    return {k: v for k, v in event.payload.items() if k != "policyVersion"}


async def _events(session: AsyncSession, before: int) -> list[OutboxEvent]:
    return [e for e in await outbox_since(session, before) if e.aggregate_type == "notebook_editor"]


async def test_a_session_start_and_end_are_audited_with_counts_only(
    client: httpx.AsyncClient,
    app: FastAPI,
    session: AsyncSession,
    caller: Caller,
    drafts_dir: Path,
) -> None:
    """The spool files are consumed, and each session event is recorded once."""
    _settings(app, drafts_dir, ai_assistant="on", ai_egress=True)
    folder = _spool(drafts_dir)
    _report(folder, "start", START)
    _report(folder, "end", END)
    caller.use("admin1")
    before = await outbox_count(session)
    assert (await client.get("/editor/access")).status_code == 200
    found = await _events(session, before)
    assert [(e.event_type, e.actor_id, e.aggregate_id) for e in found] == [
        ("notebook.assistant_session_started", "admin1", "admin1"),
        ("notebook.assistant_session_ended", "admin1", "admin1"),
    ]
    assert _counts(found[1]) == {
        "sessionId": SESSION,
        "at": "2026-11-08T09:40:00+01:00",
        "reason": "other",
        "prompts": 7,
        "acceptedEdits": 3,
        "reportedBy": "editor",
    }
    assert _counts(found[0]) == {
        "sessionId": SESSION,
        "at": "2026-11-08T09:00:00+01:00",
        "source": "startup",
        "reportedBy": "editor",
    }
    assert list(folder.iterdir()) == []
    assistant.forget_scans()
    assert (await client.get("/editor/access")).status_code == 200
    assert await _events(session, before) == found


@pytest.mark.parametrize(
    "smuggled",
    [
        {**END, "prompt": MARKER},
        {**END, "lastPrompt": MARKER},
        {**END, "reason": MARKER},
        {**END, "token": MARKER},
        {**END, "prompts": -1, "note": MARKER},
    ],
    ids=["prompt", "other-field", "free-text-reason", "token", "bad-count"],
)
async def test_a_report_with_text_is_refused_whole_and_never_stored_or_logged(
    client: httpx.AsyncClient,
    app: FastAPI,
    session: AsyncSession,
    caller: Caller,
    drafts_dir: Path,
    caplog: pytest.LogCaptureFixture,
    capsys: pytest.CaptureFixture[str],
    smuggled: Json,
) -> None:
    """The report is refused and removed, never kept."""
    _settings(app, drafts_dir, ai_assistant="on", ai_egress=True)
    folder = _spool(drafts_dir)
    _report(folder, "end", smuggled)
    caller.use("admin1")
    before = await outbox_count(session)
    with caplog.at_level(logging.DEBUG):
        assert (await client.get("/editor/access")).status_code == 200
    assert await _events(session, before) == []
    assert list(folder.iterdir()) == []
    rows = (await session.scalars(select(OutboxEvent))).all()
    assert all(MARKER not in json.dumps(r.payload) for r in rows)
    assert MARKER not in caplog.text
    captured = capsys.readouterr()
    assert MARKER not in captured.out + captured.err


async def test_only_the_persons_own_folder_counts_and_never_with_the_switch_off(
    client: httpx.AsyncClient,
    app: FastAPI,
    session: AsyncSession,
    caller: Caller,
    drafts_dir: Path,
) -> None:
    """admin2's report is not admin1's. With the switch off, the guard reads nothing."""
    other = _spool(drafts_dir, "admin2")
    _report(other, "start", START)
    caller.use("admin1")
    before = await outbox_count(session)
    _settings(app, drafts_dir, ai_assistant="on", ai_egress=True)
    assert (await client.get("/editor/access")).status_code == 200
    assert await _events(session, before) == []
    assert [p.name for p in other.iterdir()] == [f"{SESSION}.start.json"]
    _settings(app, drafts_dir)
    caller.use("admin2")
    assert (await client.get("/editor/access")).status_code == 200
    assert await _events(session, before) == []


async def test_a_link_in_place_of_the_spool_is_never_followed(
    client: httpx.AsyncClient,
    app: FastAPI,
    session: AsyncSession,
    caller: Caller,
    drafts_dir: Path,
    tmp_path: Path,
) -> None:
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    _report(elsewhere, "start", START)
    (drafts_dir / "admin1").mkdir()
    (drafts_dir / "admin1" / ".assistant").symlink_to(elsewhere)
    _settings(app, drafts_dir, ai_assistant="on", ai_egress=True)
    caller.use("admin1")
    before = await outbox_count(session)
    assert (await client.get("/editor/access")).status_code == 200
    assert await _events(session, before) == []
    assert [p.name for p in elsewhere.iterdir()] == [f"{SESSION}.start.json"]


def test_a_leaver_tombstone_names_the_person_and_nothing_else(drafts_dir: Path) -> None:
    """The request is idempotent, and the tombstone holds a time and nothing else."""
    settings = NotebookDraftSettings(dir=drafts_dir)
    assert assistant.request_home_wipe(settings, "admin1") is True
    assert assistant.request_home_wipe(settings, "admin1") is True
    tombstone = drafts_dir / ".leavers" / "admin1"
    assert tombstone.is_file()
    assert len(tombstone.read_text().strip()) <= 40
    for bad in ("..", "../admin1", "Admin1", "a/b", ""):
        assert assistant.request_home_wipe(settings, bad) is False, bad
    assert [p.name for p in (drafts_dir / ".leavers").iterdir()] == ["admin1"]
    assert assistant.request_home_wipe(NotebookDraftSettings(), "admin1") is False
