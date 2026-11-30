"""The switch in the process: a writer factory exists only when the editor is on.

With the switch off nothing here imports ``knots.repository_writer`` and the app state has
no factory, so no request can reach a repository write: the route's first dependency
(:func:`get_writer_factory`) answers 404 before anything else runs. The protocol below
keeps the service free of the git writer's types.
"""

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import Protocol

from fastapi import FastAPI, Request

from vibesoar_api.config_editor.settings import EditorMode, EditorSettings
from vibesoar_api.flows.settings import FlowApiSettings
from vibesoar_api.kernel.errors import ApiError
from vibesoar_contracts.enums import ErrorCode

STATE_KEY = "config_editor"


@dataclass(frozen=True)
class Written:
    commit_sha: str
    merge_request_iid: int | None = None


class WriteRefusedError(Exception):
    """The writer refused: ``stale_base``, ``path_refused``, ``no_change`` or
    ``repository_unavailable``. Carries no file content."""

    def __init__(self, reason: str, head: str | None = None) -> None:
        super().__init__(reason)
        self.reason = reason
        self.head = head


class ProposalWriter(Protocol):
    def write(
        self,
        *,
        base_commit: str,
        documents: Mapping[str, bytes],
        existing: frozenset[str],
        message: str,
        author_name: str,
        author_email: str,
        proposal_id: str,
        at: datetime,
    ) -> Written: ...


WriterFactory = Callable[[FlowApiSettings], ProposalWriter]


@dataclass(frozen=True)
class EditorOn:
    """Present on ``app.state`` only while the switch is on."""

    make_writer: WriterFactory


def install(app: FastAPI, settings: EditorSettings) -> None:
    """Put the writer factory on ``app.state`` while the switch is on. The local writer is
    imported here, and only here: with the switch off the git writer is never loaded."""
    if settings.ui_editor is EditorMode.LOCAL:
        from vibesoar_api.config_editor.local import local_writer

        setattr(app.state, STATE_KEY, EditorOn(local_writer))


def get_editor(request: Request) -> EditorOn:
    """The route's first dependency: 404 unless the switch is on (before authentication,
    so the route is indistinguishable from a missing one)."""
    editor = getattr(request.app.state, STATE_KEY, None)
    if not isinstance(editor, EditorOn):
        raise ApiError(404, ErrorCode.NOT_FOUND, "Not found")
    return editor
