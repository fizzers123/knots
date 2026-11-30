"""Claude in the editor (NB-075, ADR 0022 E5): the ``ai-assistant`` switch, the audit of
the person's Claude sessions (counts only) and the wipe of a leaver's editor home.

**The switch.** ``VIBESOAR_NOTEBOOK_DRAFTS_AI_ASSISTANT`` (``off`` by default) is what a
platform admin turns on together with the egress entry of ``infra/editor/egress/``
(``VIBESOAR_NOTEBOOK_DRAFTS_AI_EGRESS``). Off, the drafts say ``switched_off``; on without
the egress entry (an air-gapped install), ``no_egress``. The editor reads the same switch
(``KNOTS_EDITOR_AI_ASSISTANT``): off, Claude Code is not even loaded.

**Session audit.** The editor's managed Claude Code hooks (``infra/editor/claude/``) leave
one small file per session start and end in the person's own drafts folder:
``<drafts>/<user>/.assistant/<session>.start.json`` and ``.end.json``, with times, the
number of prompts and of accepted edits, and nothing else. The editor's guard
(``GET /editor/access``, which nginx calls with the person's session) claims them, checks
each against a strict schema and writes one audit record per file
(``notebook.assistant_session_started``, ``notebook.assistant_session_ended``), attributed
to the authenticated person and only from that person's own folder. A prompt, a file
name, a path or a token never reaches KNOTS: the schema has no field for them, and a file
with any other field is refused (counted in the log, never read further).

**The wipe.** :func:`request_home_wipe` leaves a tombstone ``<drafts>/.leavers/<user>``.
The editor's person router (``infra/editor/claude/knots_claude/people.py``) stops that
person's editor, deletes their editor home (with the Claude sign-in) and removes the
tombstone; until then it refuses the person.
"""

import os
import re
import stat
import time
from datetime import datetime
from pathlib import Path
from typing import Annotated, Final, Literal

import structlog
from pydantic import BaseModel, ConfigDict, Field, JsonValue, ValidationError
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.kernel.events import emit
from vibesoar_api.kernel.principal import Principal
from vibesoar_api.notebook_drafts.settings import NotebookDraftSettings
from vibesoar_contracts.notebooks import AiAssistantOffReason, AiAssistantStatus

log = structlog.get_logger(__name__)

AUDIT_ASSISTANT_SESSION_STARTED: Final = "notebook.assistant_session_started"
AUDIT_ASSISTANT_SESSION_ENDED: Final = "notebook.assistant_session_ended"
AGGREGATE_EDITOR: Final = "notebook_editor"
"""The aggregate of a session record: the person's editor (``aggregate_id`` their id)."""
SPOOL: Final = ".assistant"
"""``<drafts>/<user>/.assistant/``: the hooks' session files (never a draft: drafts are
``<capability>-<date>`` folders and dot files are no content)."""
LEAVERS: Final = ".leavers"
"""``<drafts>/.leavers/<user>``: the editor wipes that person's home (the leaver process)."""
MAX_FILES: Final = 50
"""Session files claimed per guard call; the rest wait for the next one."""
MAX_BYTES: Final = 2048
SCAN_SECONDS: Final = 10.0
"""At most one look at a person's folder per process and 10 s: nginx calls the guard on
every editor request."""
MAX_COUNT: Final = 100_000

_NAME: Final = re.compile(r"^(?P<session>[A-Za-z0-9-]{8,64})\.(?P<kind>start|end)\.json$")
_USER: Final = re.compile(r"^[a-z][a-z0-9_.-]{1,63}$")
"""``UserId`` of the contracts: one path component, never ``.`` or ``..``."""
_scanned: dict[str, float] = {}

Count = Annotated[int, Field(ge=0, le=MAX_COUNT)]


class _Report(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=False)

    schema_version: Literal[1] = Field(alias="schema")
    session_id: str = Field(alias="sessionId", pattern=r"^[A-Za-z0-9-]{8,64}$")
    at: datetime


class SessionStarted(_Report):
    kind: Literal["start"]
    source: Literal["startup", "resume", "clear", "compact", "other"]


class SessionEnded(_Report):
    kind: Literal["end"]
    reason: Literal["clear", "resume", "logout", "prompt_input_exit", "other"]
    prompts: Count
    accepted_edits: Count = Field(alias="acceptedEdits")


def status(settings: NotebookDraftSettings) -> AiAssistantStatus:
    """What the edit page shows (``NotebookDraft.assistant``): never an account, a token or
    the organisation's id."""
    restricted = settings.ai_organisation_restricted
    if settings.ai_assistant != "on":
        return AiAssistantStatus(
            enabled=False,
            off_reason=AiAssistantOffReason.SWITCHED_OFF,
            organisation_restricted=restricted,
        )
    if not settings.ai_egress:
        return AiAssistantStatus(
            enabled=False,
            off_reason=AiAssistantOffReason.NO_EGRESS,
            organisation_restricted=restricted,
        )
    return AiAssistantStatus(enabled=True, off_reason=None, organisation_restricted=restricted)


def _open_dir(name: str, dir_fd: int | None) -> int | None:
    try:
        fd = os.open(
            name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=dir_fd
        )
    except OSError:
        return None
    return fd


def _spool(settings: NotebookDraftSettings, user_id: str) -> int | None:
    """The person's spool folder, opened component by component without following a link."""
    if settings.dir is None or not _USER.match(user_id):
        return None
    root = _open_dir(str(settings.dir), None)
    if root is None:
        return None
    try:
        person = _open_dir(user_id, root)
        if person is None:
            return None
        try:
            return _open_dir(SPOOL, person)
        finally:
            os.close(person)
    finally:
        os.close(root)


def _read(dir_fd: int, name: str) -> bytes | None:
    try:
        fd = os.open(
            name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=dir_fd
        )
    except OSError:
        return None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_BYTES:
            return None
        return os.read(fd, MAX_BYTES + 1)
    finally:
        os.close(fd)


def _start_before_end(name: str) -> tuple[str, bool]:
    """Sorts a session's files by session, its start file before its end file."""
    return name.split(".")[0], name.endswith(".end.json")


def _claim(dir_fd: int) -> list[tuple[str, bytes | None]]:
    """Up to :data:`MAX_FILES` session files, each renamed to ``.claimed`` first so that
    two API processes never record the same file."""
    claimed: list[tuple[str, bytes | None]] = []
    names = [n for n in os.listdir(dir_fd) if _NAME.match(n)]
    for name in sorted(names, key=_start_before_end):
        if len(claimed) >= MAX_FILES:
            break
        try:
            os.rename(name, f"{name}.claimed", src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        except OSError:
            continue
        claimed.append((name, _read(dir_fd, f"{name}.claimed")))
    return claimed


def _parse(name: str, data: bytes | None) -> SessionStarted | SessionEnded | None:
    match = _NAME.match(name)
    if match is None or data is None or len(data) > MAX_BYTES:
        return None
    model: type[SessionStarted] | type[SessionEnded] = (
        SessionStarted if match["kind"] == "start" else SessionEnded
    )
    try:
        report = model.model_validate_json(data)
    except ValidationError:
        return None
    return report if report.session_id == match["session"] else None


def _payload(report: SessionStarted | SessionEnded) -> dict[str, JsonValue]:
    body: dict[str, JsonValue] = {"sessionId": report.session_id, "at": report.at.isoformat()}
    if isinstance(report, SessionStarted):
        body["source"] = report.source
    else:
        body |= {
            "reason": report.reason,
            "prompts": report.prompts,
            "acceptedEdits": report.accepted_edits,
        }
    body["reportedBy"] = "editor"
    return body


async def record_sessions(
    session: AsyncSession, principal: Principal, settings: NotebookDraftSettings
) -> int:
    """One audit record per session file of the caller's own spool (see the module). The
    files are deleted once the records are committed. Returns the records written."""
    user_id = principal.user_id
    now = time.monotonic()
    if settings.dir is None or now - _scanned.get(user_id, -SCAN_SECONDS) < SCAN_SECONDS:
        return 0
    _scanned[user_id] = now
    spool = _spool(settings, user_id)
    if spool is None:
        return 0
    try:
        claimed = _claim(spool)
        if not claimed:
            return 0
        written = 0
        refused = 0
        for name, data in claimed:
            report = _parse(name, data)
            if report is None:
                refused += 1
                continue
            emit(
                session,
                event_type=(
                    AUDIT_ASSISTANT_SESSION_STARTED
                    if isinstance(report, SessionStarted)
                    else AUDIT_ASSISTANT_SESSION_ENDED
                ),
                aggregate_type=AGGREGATE_EDITOR,
                aggregate_id=user_id,
                actor_id=user_id,
                payload=_payload(report),
            )
            written += 1
        if refused:
            log.warning("assistant_report_refused", user_id=user_id, count=refused)
        await session.commit()
        for name, _ in claimed:
            try:
                os.unlink(f"{name}.claimed", dir_fd=spool)
            except OSError:
                continue
        return written
    finally:
        os.close(spool)


def forget_scans() -> None:
    """Tests: the next guard call looks at every person's folder again."""
    _scanned.clear()


def request_home_wipe(settings: NotebookDraftSettings, user_id: str) -> bool:
    """Ask the editor to delete ``user_id``'s editor home (with their Claude sign-in) and
    to refuse them until it has (ADR 0022 E5, the leaver process). Idempotent; ``False``
    when there is no drafts folder or the id is not a user id. Writes no secret: the file
    holds the time it was asked."""
    if settings.dir is None or not _USER.match(user_id):
        return False
    folder = Path(settings.dir) / LEAVERS
    folder.mkdir(mode=0o770, exist_ok=True)
    if folder.is_symlink() or not folder.is_dir():
        return False
    fd = os.open(
        folder / user_id,
        os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW | os.O_CLOEXEC,
        0o660,
    )
    try:
        os.write(fd, f"{datetime.now().astimezone().isoformat()}\n".encode())
    finally:
        os.close(fd)
    return True


__all__ = [
    "AUDIT_ASSISTANT_SESSION_ENDED",
    "AUDIT_ASSISTANT_SESSION_STARTED",
    "SessionEnded",
    "SessionStarted",
    "forget_scans",
    "record_sessions",
    "request_home_wipe",
    "status",
]
