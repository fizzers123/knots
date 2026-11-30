"""FT-012's move: every notebook of the content repository into its kind's folder.

``capabilities/<capability>/<stem>.ipynb`` becomes ``capabilities/<capability>/<folder>/
<stem>.ipynb`` (``vibesoar_connector_sdk.content.layout``). The move is **one commit of
renames only** on the content branch: the same blobs at the new paths, nothing else, so
every hash a version, an approval or a promotion is bound to stays (the notebook, its
test, its compiled definition, its scenarios, the manifest), the sync registers no new
version and no owner approval is needed. It is authored by the KNOTS release identity
(``knots@<first author domain>``, ``facts.RELEASE_AUTHOR``), never by a person: the commit
is in the contributor range of the next version of every notebook of the folder, and a
person there would lose the four eyes over it.

- **Idempotent:** a repository whose notebooks are all in their folders is left as it is
  (``moved: 0``, no commit, no audit record).
- **Synced first:** the move refuses while the content branch holds commits the sync has
  not read (``unsynced_commits``: the head of the last ``notebook.versions_synced`` is not
  the branch's head); run the sync, then the move. The sync after the move registers
  nothing new and gives the flow kinds' ``flows`` rows their new path.
- **Audited:** one ``notebook.layout_moved`` event (one audit record, no activity entry:
  no work item is involved) with the commit, the count and the renames by path.
- **Compare and swap:** the branch moves only from the head the plan read
  (``content_moved`` otherwise); nothing else is written.

``vs-notebooks move-tiers`` runs it on the host (runbook, upgrade step); the demo reset
and the homelab restore run it after they bring an older repository back.
"""

import asyncio
from dataclasses import dataclass, field
from typing import Final

from pydantic import JsonValue
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.notebook_drafts.git import ContentGit, DraftGitError, Identity
from vibesoar_api.notebooks import events
from vibesoar_api.notebooks.facts import RELEASE_AUTHOR
from vibesoar_connector_sdk.content.layout import repository_tier_moves
from vibesoar_contracts.notebooks import AUDIT_NOTEBOOK_VERSIONS_SYNCED, CAPABILITIES_FOLDER
from vibesoar_db import models as db
from vibesoar_db.rls import apply_system_scope

AUDIT_NOTEBOOK_LAYOUT_MOVED: Final = "notebook.layout_moved"
"""FT-012: the move commit of the content repository (``tiers``)."""
MOVE_SUBJECT: Final = "capabilities: every notebook in its kind's folder (FT-012)"
MOVE_TRAILER: Final = "Knots-Move: tiers"
MAX_LISTED: Final = 500


class MoveRefusedError(Exception):
    """The move did not happen; ``reason`` says why (a code, never a path or a value)."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class MovePlan:
    head: str
    """The content branch's head the plan read."""
    moves: dict[str, str] = field(default_factory=dict)
    """Old path to new path, every capability folder."""


@dataclass(frozen=True)
class MoveResult:
    head: str
    commit_sha: str | None
    """``None``: nothing to move (idempotent)."""
    moves: dict[str, str] = field(default_factory=dict)


def release_identity(domains: frozenset[str]) -> Identity:
    """``knots@<first author domain>``: the sync maps it to ``knots``, nobody's login."""
    if not domains:
        raise MoveRefusedError("no_author_domain")
    return Identity(name="KNOTS", email=f"{RELEASE_AUTHOR}@{sorted(d.lower() for d in domains)[0]}")


def plan(git: ContentGit) -> MovePlan:
    """What the move would rename at the content branch's head (blocking)."""
    try:
        head = git.content_head()
        tree = git.tree(head, CAPABILITIES_FOLDER)
    except DraftGitError:
        raise MoveRefusedError("repository_unavailable") from None
    blobs = [path for path, entry in tree.items() if entry.type == "blob"]
    return MovePlan(head=head, moves=repository_tier_moves(blobs))


def commit(git: ContentGit, found: MovePlan, who: Identity) -> str:
    """The move commit on the content branch, from the plan's head only (blocking)."""
    try:
        sha = git.commit_renames(
            found.head, CAPABILITIES_FOLDER, found.moves, MOVE_SUBJECT, [MOVE_TRAILER], who
        )
    except DraftGitError:
        raise MoveRefusedError("repository_unavailable") from None
    if not git.move(f"refs/heads/{git.branch}", sha, found.head):
        raise MoveRefusedError("content_moved")
    return sha


async def last_synced_head(session: AsyncSession) -> str | None:
    """``headCommitSha`` of the newest ``notebook.versions_synced`` (system scope, read in a
    savepoint that ends it), ``None`` before the first sync."""
    statement = (
        select(db.OutboxEvent.payload)
        .where(
            db.OutboxEvent.event_type == AUDIT_NOTEBOOK_VERSIONS_SYNCED,
            db.OutboxEvent.aggregate_type == events.AGGREGATE_REPOSITORY,
        )
        .order_by(db.OutboxEvent.id.desc())
        .limit(1)
    )
    await session.flush()
    savepoint = await session.begin_nested()
    try:
        await apply_system_scope(session)
        payload = await session.scalar(statement)
    finally:
        await savepoint.rollback()
    head = payload.get("headCommitSha") if isinstance(payload, dict) else None
    return head if isinstance(head, str) else None


def record(session: AsyncSession, result: MoveResult, actor_id: str | None) -> None:
    """The one audit record of a move that committed (``notebook.layout_moved``)."""
    if result.commit_sha is None:
        return
    moved: list[JsonValue] = [
        {"from": old, "to": new} for old, new in sorted(result.moves.items())[:MAX_LISTED]
    ]
    events.emit_step(
        session,
        actor_id,
        AUDIT_NOTEBOOK_LAYOUT_MOVED,
        events.AGGREGATE_REPOSITORY,
        CAPABILITIES_FOLDER,
        {
            "headCommitSha": result.head,
            "commitSha": result.commit_sha,
            "moved": len(result.moves),
            "renames": moved,
            "author": RELEASE_AUTHOR,
        },
    )


async def move_tiers(session: AsyncSession, git: ContentGit, domains: frozenset[str]) -> MoveResult:
    """The move (``vs-notebooks move-tiers``): synced first, one commit, one audit record.
    Raises ``MoveRefusedError``."""
    found = await asyncio.to_thread(plan, git)
    if not found.moves:
        return MoveResult(head=found.head, commit_sha=None)
    if await last_synced_head(session) != found.head:
        raise MoveRefusedError("unsynced_commits")
    who = release_identity(domains)
    sha = await asyncio.to_thread(commit, git, found, who)
    result = MoveResult(head=found.head, commit_sha=sha, moves=dict(found.moves))
    record(session, result, None)
    await session.flush()
    return result


__all__ = [
    "AUDIT_NOTEBOOK_LAYOUT_MOVED",
    "MOVE_SUBJECT",
    "MOVE_TRAILER",
    "MovePlan",
    "MoveRefusedError",
    "MoveResult",
    "commit",
    "last_synced_head",
    "move_tiers",
    "plan",
    "record",
    "release_identity",
]
