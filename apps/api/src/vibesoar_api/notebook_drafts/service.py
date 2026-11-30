"""Draft workspaces (NB-074, ADR 0022 E3): open, list, submit and discard.

A draft is a git branch ``draft/<user>/<capability>-<date>`` of the content repository
and a worktree of it with only ``capabilities/<capability>/`` checked out, in the drafts
folder the editor mounts (``<dir>/<user>/<capability>-<date>``). There is no table: the
branch, the worktree and the submit's commit are the whole state, so a promotion redesign
around git keeps them as they are.

- **Open** (``notebook.deploy``: who may author a notebook today, the platform admins):
  creates the branch at the content branch's head and its worktree, or reopens the
  caller's draft of the capability (one per person and capability).
- **Saving** in the editor writes the worktree only. Nothing runs, nothing is a version,
  nothing is audited (a save changes nothing that runs).
- **Submit, first call** (an open draft): the saved files, read without trusting the
  worktree (``workspace.py``), become **one commit of the person** on the content branch:
  its parent is the branch's head, its tree that head's with the draft's changes, author
  and committer the person as the sync maps them (``<login>@<first author domain>``), the
  trailers ``Knots-Draft: <branch>`` and ``Assisted-by: Claude`` when the person says so.
  Refused before anything is written: a stale view (``stale_draft``), nothing changed
  (``draft_unchanged``), a link, a special file or a name outside the folder rules
  (``draft_invalid``), a file the content branch changed since the draft started
  (``draft_conflict``), and anything the sync would refuse that the branch does not
  already refuse (``draft_refused``, the sync's own reason codes). Then **the real sync**
  (``vibesoar_api.notebooks.sync``) registers the versions and queues their tests; if it
  refuses, both branches are put back. The worktree is removed: a submitted draft is
  frozen.
- **Submit, second call** (a submitted draft, once the worker's tests passed): the
  notebook's version at the submit's commit goes to TEST through ``NotebookDeploy``
  (``vibesoar_api.notebooks.lifecycle.deploy``) with the person's justification; its
  refusals are the deploy route's. The draft is closed (its branch removed).

From TEST on every gate of the notebook's kind applies unchanged (scenarios, shadow,
owner approval, four-eyes, canary): the person who submitted is the version's author, an
``Assisted-by`` trailer changes nothing about who may promote. A draft never deploys or
promotes by itself: only the person's second submit deploys, only another platform admin
promotes.

**Git and the database never disagree (FT-002).** Each step commits its transaction
itself, before it answers, and orders its git changes around that commit:

- the **reversible** git changes come first, because the database needs them (the
  submit's sync reads the content branch) or because they are the step (a branch
  created, moved or removed); each is a ref change checked against its old value, so it
  can be put back exactly;
- then the database decides: the audit event, the versions, the deploy, **the commit**.
  If anything there fails, the commit included, the ref changes are put back
  (``_undone_if_failed``) and the step fails as a whole: no commit on the content branch
  without its versions and its audit record, no draft gone without its audit record;
- only then the one **irreversible** change, removing the worktree (the saved files of
  an open draft live only there): first its registration on the repository's side,
  then its folder. A folder that cannot be removed changes no state: without its
  registration a submitted draft reads as submitted, a discarded one has no branch any
  more, and the next open of the same name removes the folder first.

The database cannot decide first for a submit, as its sync registers what the content
branch holds; so every step compensates instead, the same way.
"""

import asyncio
import re
from collections.abc import AsyncIterator, Callable, Mapping
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import date, datetime
from pathlib import Path
from typing import Final

import structlog
from knots.repository import LocalGitRepository, RepositoryError, author_login
from pydantic import JsonValue
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.connector_content.settings import ConnectorContentSettings
from vibesoar_api.flows.settings import FlowApiSettings
from vibesoar_api.kernel.errors import ApiError
from vibesoar_api.kernel.principal import Principal
from vibesoar_api.notebook_drafts import assistant
from vibesoar_api.notebook_drafts import workspace as files
from vibesoar_api.notebook_drafts.git import ContentGit, DraftGitError, Identity
from vibesoar_api.notebook_drafts.settings import NotebookDraftSettings
from vibesoar_api.notebooks import events, lifecycle, rules, sync, views
from vibesoar_api.notebooks.content import read_files, snapshot_of
from vibesoar_api.notebooks.storage import conflict, not_found, parse_storage_id, require
from vibesoar_api.tickets.mutations import ensure_caller
from vibesoar_connector_sdk.content.layout import is_tiered, repository_file_at, tier_moves
from vibesoar_contracts.enums import Capability, ErrorCode
from vibesoar_contracts.notebooks import (
    AUDIT_NOTEBOOK_DRAFT_DISCARDED,
    AUDIT_NOTEBOOK_DRAFT_OPENED,
    AUDIT_NOTEBOOK_DRAFT_SUBMITTED,
    CAPABILITIES_FOLDER,
    DRAFT_BRANCH_PREFIX,
    MAX_DRAFT_PATHS,
    AssistantId,
    NotebookDeploy,
    NotebookDraft,
    NotebookDraftDiscard,
    NotebookDraftState,
    NotebookDraftSubmit,
    NotebookSyncRefused,
    NotebookVersionRef,
    notebook_id,
)
from vibesoar_db import models as db
from vibesoar_policy.model import Action, ResourceKind

DRAFT_LOCK: Final = 0x4B4E4454
"""``pg_advisory_xact_lock(DRAFT_LOCK, hashtext(branch))``: one step per draft at a time."""
DRAFT_TRAILER: Final = "Knots-Draft"
ASSISTED_TRAILER: Final = views.ASSISTED_TRAILER
ASSISTANT_NAMES: Final[Mapping[AssistantId, str]] = views.ASSISTANT_NAMES
SOURCE_ROOT: Final = Path(__file__).resolve().parents[5]
"""The KNOTS source tree this API runs from: never a content repository."""
_NAME: Final = re.compile(r"^(?P<capability>[a-z_]+)-(?P<day>[0-9]{4}-[0-9]{2}-[0-9]{2})$")


log = structlog.get_logger("vibesoar.notebook_drafts")


def unavailable(message: str, reason: str) -> ApiError:
    return ApiError(503, ErrorCode.INTERNAL, message, {"reason": reason})


@asynccontextmanager
async def _undone_if_failed(
    undo: Callable[[], object], step: str, branch: str
) -> AsyncIterator[None]:
    """The database's part of a step whose git changes are made: if anything inside fails,
    the commit included, ``undo`` (blocking) puts the refs back before the error goes on,
    so git never holds what the database did not record (FT-002). Each step commits inside
    it, before the answer (BD-015), so a failed commit is undone in git as well. A failed
    undo is logged with the step and the branch only."""
    try:
        yield
    except BaseException:
        try:
            await asyncio.to_thread(undo)
        except (DraftGitError, OSError):
            log.error("notebook_draft_undo_failed", step=step, branch=branch)
        raise


@dataclass(frozen=True)
class Drafts:
    """Where drafts are kept for this request: the content repository and the folder."""

    git: ContentGit
    repository: LocalGitRepository
    root: Path
    flows: FlowApiSettings
    content: ConnectorContentSettings
    settings: NotebookDraftSettings


@dataclass(frozen=True)
class DraftsConfig:
    """What a request was configured with; checked only after the caller is authorized,
    so a refused caller learns nothing about the configuration."""

    repository: LocalGitRepository
    settings: NotebookDraftSettings
    flows: FlowApiSettings
    content: ConnectorContentSettings

    def resolve(self) -> "Drafts":
        return drafts_of(self.repository, self.settings, self.flows, self.content)


def drafts_of(
    repository: LocalGitRepository,
    settings: NotebookDraftSettings,
    flows: FlowApiSettings,
    content: ConnectorContentSettings,
) -> Drafts:
    """The configured content repository and drafts folder, or 503. Never the KNOTS source
    tree (its ``.git`` is not a content repository), never a drafts folder inside the
    repository."""
    if settings.dir is None:
        raise unavailable("Draft workspaces are not configured", "drafts_unavailable")
    root = repository.root.resolve()
    folder = settings.dir.resolve()
    if (
        root == SOURCE_ROOT
        or root in SOURCE_ROOT.parents
        or (root / "apps" / "api" / "src" / "vibesoar_api").is_dir()
    ):
        raise unavailable(
            "The content repository is the KNOTS source tree", "content_repository_refused"
        )
    if folder == root or root in folder.parents or folder in root.parents:
        raise unavailable(
            "The drafts folder overlaps the content repository", "drafts_folder_refused"
        )
    return Drafts(ContentGit(root, repository.branch), repository, folder, flows, content, settings)


@dataclass(frozen=True)
class Draft:
    branch: str
    user_id: str
    capability: Capability
    opened_on: date
    head: str
    folder: Path
    """``<drafts>/<user>/<capability>-<date>``: the worktree."""

    @property
    def workspace(self) -> str:
        return (
            f"{self.user_id}/{self.capability.value}-{self.opened_on.isoformat()}/"
            f"{CAPABILITIES_FOLDER}/{self.capability.value}"
        )


def _parse(name: str, head: str, root: Path) -> Draft | None:
    parts = name.split("/")
    if len(parts) != 3 or parts[0] != DRAFT_BRANCH_PREFIX:
        return None
    match = _NAME.match(parts[2])
    if match is None:
        return None
    try:
        capability = Capability(match["capability"])
        day = date.fromisoformat(match["day"])
    except ValueError:
        return None
    user = parts[1]
    if author_login(f"{user}@x", frozenset({"x"})) != user:
        return None
    return Draft(name, user, capability, day, head, root / user / parts[2])


def _drafts(found: Drafts, capability: Capability, user: str | None = None) -> list[Draft]:
    prefix = f"{DRAFT_BRANCH_PREFIX}/{user}/" if user is not None else f"{DRAFT_BRANCH_PREFIX}/"
    drafts = [
        draft
        for name, head in found.git.branches(prefix).items()
        if (draft := _parse(name, head, found.root)) is not None and draft.capability is capability
    ]
    return sorted(drafts, key=lambda d: (d.user_id, d.opened_on))


def _own(found: Drafts, principal: Principal, capability: Capability) -> Draft | None:
    mine = _drafts(found, capability, principal.user_id)
    return mine[-1] if mine else None


async def _lock(session: AsyncSession, branch: str) -> None:
    await session.execute(
        text("SELECT pg_advisory_xact_lock(:ns, hashtext(:branch))"),
        {"ns": DRAFT_LOCK, "branch": branch},
    )


def _has_worktree(found: Drafts, draft: Draft) -> bool:
    return draft.folder.is_dir() and found.git.admin_dir(draft.folder) is not None


def _submitted(found: Drafts, draft: Draft) -> bool:
    if _has_worktree(found, draft):
        return False
    return (DRAFT_TRAILER, draft.branch) in found.git.trailers(draft.head)


@dataclass(frozen=True)
class Held:
    """What a draft holds now: its state, its files' blob ids and what they change."""

    state: NotebookDraftState
    blobs: dict[str, str]
    changed: list[str]
    saved: files.Saved | None
    """Open drafts: the saved files (``None`` for a submitted one)."""


def _held_submitted(found: Drafts, draft: Draft) -> Held:
    """Blocking: what a submitted draft holds, read from its commit alone (git)."""
    git = found.git
    folder = files.folder_of(draft.capability)
    tree = {p: e for p, e in git.tree(draft.head, folder).items() if e.type == "blob"}
    blobs = {p: e.oid for p, e in tree.items()}
    parent = git.commit_of(f"{draft.head}^")
    changed = sorted(git.changed(parent, draft.head, folder)) if parent else sorted(blobs)
    return Held(NotebookDraftState.SUBMITTED, blobs, changed, None)


def _held(found: Drafts, draft: Draft) -> Held:
    """Blocking: git and the worktree."""
    if _submitted(found, draft):
        return _held_submitted(found, draft)
    git = found.git
    folder = files.folder_of(draft.capability)
    tree = {p: e for p, e in git.tree(draft.head, folder).items() if e.type == "blob"}
    if not _has_worktree(found, draft):
        blobs = {p: e.oid for p, e in tree.items()}
        return Held(NotebookDraftState.OPEN, blobs, [], None)
    saved = files.read_saved(found.root, draft.folder, draft.capability)
    fmt = git.object_format()
    blobs = {p: files.blob_id(data, fmt) for p, data in saved.files.items()}
    changed = sorted(
        {p for p, oid in blobs.items() if tree.get(p) is None or tree[p].oid != oid}
        | {p for p in tree if p not in blobs}
    )
    return Held(NotebookDraftState.OPEN, blobs, changed, saved)


async def _versions_at(
    session: AsyncSession, capability: Capability, commit: str
) -> list[NotebookVersionRef]:
    refs: list[NotebookVersionRef] = []
    flows = await session.execute(
        select(db.Flow.notebook_stem, db.FlowVersion.version)
        .join(db.FlowVersion, db.FlowVersion.flow_id == db.Flow.id)
        .where(db.Flow.capability_id == capability, db.FlowVersion.commit_sha == commit)
    )
    for stem, number in flows.all():
        if stem is not None:
            refs.append(
                NotebookVersionRef(
                    notebook_id=notebook_id(capability, stem), version=number, commit_sha=commit
                )
            )
    connectors = await session.execute(
        select(db.ConnectorVersion.connector_id, db.ConnectorVersion.version).where(
            db.ConnectorVersion.connector_id.like(f"{capability.value}--%"),
            db.ConnectorVersion.commit_sha == commit,
        )
    )
    for connector_id, number in connectors.all():
        parsed = parse_storage_id(connector_id)
        if parsed is not None and parsed[0] is capability:
            refs.append(
                NotebookVersionRef(
                    notebook_id=notebook_id(capability, parsed[1]),
                    version=number,
                    commit_sha=commit,
                )
            )
    return sorted(refs, key=lambda r: (r.notebook_id, r.version))


def _assisted(found: Drafts, commit: str) -> list[AssistantId]:
    """The submit's ``Assisted-by:`` trailers, read as the notebook views read them."""
    return views.assisted_by(found.repository, [commit]).get(commit, [])


async def _view(
    session: AsyncSession,
    found: Drafts,
    draft: Draft,
    principal: Principal,
    held: Held | None = None,
    *,
    state: NotebookDraftState | None = None,
) -> NotebookDraft:
    if held is None:
        held = await asyncio.to_thread(_held, found, draft)
    current = state or held.state
    submitted = held.state is NotebookDraftState.SUBMITTED
    shown = (
        draft.workspace
        if current is NotebookDraftState.OPEN
        and draft.user_id == principal.user_id
        and draft.folder.is_dir()
        else None
    )
    return NotebookDraft(
        branch=draft.branch,
        user_id=draft.user_id,
        capability=draft.capability,
        opened_on=draft.opened_on,
        state=current,
        head_commit_sha=draft.head,
        content_sha256=files.content_sha256(held.blobs),
        changed_paths=held.changed[:MAX_DRAFT_PATHS],
        workspace=shown,
        versions=await _versions_at(session, draft.capability, draft.head) if submitted else [],
        assisted_by=await asyncio.to_thread(_assisted, found, draft.head) if submitted else [],
        assistant=assistant.status(found.settings),
    )


async def list_drafts(
    session: AsyncSession, principal: Principal, config: DraftsConfig, capability: Capability
) -> list[NotebookDraft]:
    """Every open or submitted draft of the capability, for the notebook's readers
    (auditors read only). The editor folder only for the caller's own open draft. Without
    a drafts folder there are none (an empty list, not 503, so the notebook page reads)."""
    rules.require_reader(principal)
    if config.settings.dir is None:
        return []
    found = config.resolve()
    try:
        drafts = await asyncio.to_thread(_drafts, found, capability)
        return [await _view(session, found, d, principal) for d in drafts]
    except DraftGitError:
        raise unavailable(
            "The content repository is not available", "repository_unavailable"
        ) from None


def _require_author(principal: Principal) -> None:
    """Who may open, submit or discard a draft: who may author the notebook today, the
    platform admins (``notebook.deploy``, ADR 0022 E3). The policy checks that action on
    a notebook version (``vibesoar_policy.engine``), as the deploy route does."""
    rules.require(principal, Action.NOTEBOOK_DEPLOY, ResourceKind.NOTEBOOK_VERSION)


def _emit(
    session: AsyncSession,
    principal: Principal,
    event_type: str,
    capability: Capability,
    stem: str,
    payload: Mapping[str, JsonValue],
    justification: str | None = None,
) -> None:
    events.emit_step(
        session,
        principal.user_id,
        event_type,
        events.AGGREGATE_NOTEBOOK,
        notebook_id(capability, stem),
        payload,
        justification=justification,
    )


def _open_blocking(
    found: Drafts, principal: Principal, capability: Capability, stem: str, today: date
) -> tuple[Draft, bool]:
    git = found.git
    head = git.content_head()
    folder = files.folder_of(capability)
    if repository_file_at(git.tree(head, folder), capability, stem) is None:
        raise not_found()
    existing = _own(found, principal, capability)
    if existing is not None:
        if _submitted(found, existing):
            raise conflict(
                "Your draft of this capability is submitted: deploy or discard it first",
                "draft_submitted",
                branch=existing.branch,
            )
        if not _has_worktree(found, existing):
            files.remove(found.root, existing.folder)
            git.prune_worktrees()
            files.prepare(found.root, existing.folder)
            git.add_worktree(existing.folder, existing.branch, folder)
        return existing, True
    name = f"{capability.value}-{today.isoformat()}"
    branch = f"{DRAFT_BRANCH_PREFIX}/{principal.user_id}/{name}"
    if not git.valid_branch(branch):
        raise conflict("The user id cannot name a git branch", "draft_branch_invalid")
    draft = Draft(
        branch, principal.user_id, capability, today, head, found.root / principal.user_id / name
    )
    files.remove(found.root, draft.folder)
    git.prune_worktrees()
    if not git.move(f"refs/heads/{branch}", head, None):
        raise conflict("The draft branch exists", "draft_exists", branch=branch)
    try:
        files.prepare(found.root, draft.folder)
        git.add_worktree(draft.folder, branch, folder)
    except (DraftGitError, OSError):
        files.remove(found.root, draft.folder)
        git.prune_worktrees()
        git.delete(f"refs/heads/{branch}", head)
        raise
    return draft, False


async def open_draft(
    session: AsyncSession,
    principal: Principal,
    config: DraftsConfig,
    capability: Capability,
    stem: str,
    now: datetime,
) -> NotebookDraft:
    _require_author(principal)
    found = config.resolve()
    await _lock(session, f"{DRAFT_BRANCH_PREFIX}/{principal.user_id}/{capability.value}")
    try:
        draft, reopened = await asyncio.to_thread(
            _open_blocking, found, principal, capability, stem, now.date()
        )
    except (DraftGitError, OSError):
        raise unavailable(
            "The draft workspace cannot be created", "repository_unavailable"
        ) from None

    def _undo_open() -> None:
        """A new draft goes again; a reopened one keeps its branch (it was there before)
        and the checkout of it, which changes nothing about its state."""
        if not reopened:
            _close_worktree(found, draft)
            found.git.delete(f"refs/heads/{draft.branch}", draft.head)

    async with _undone_if_failed(_undo_open, "open", draft.branch):
        await ensure_caller(session, principal)
        _emit(
            session,
            principal,
            AUDIT_NOTEBOOK_DRAFT_OPENED,
            capability,
            stem,
            {"branch": draft.branch, "headCommitSha": draft.head, "reopened": reopened},
        )
        await session.flush()
        view = await _view(session, found, draft, principal)
        await session.commit()
    return view


async def _mine(found: Drafts, principal: Principal, capability: Capability) -> Draft:
    try:
        draft = await asyncio.to_thread(_own, found, principal, capability)
    except DraftGitError:
        raise unavailable(
            "The content repository is not available", "repository_unavailable"
        ) from None
    if draft is None:
        raise not_found("Notebook draft")
    return draft


def _stale(held: Held, draft: Draft, head: str, content: str) -> None:
    if (head, content) != (draft.head, files.content_sha256(held.blobs)):
        raise conflict("The draft changed since it was shown", "stale_draft")


async def submit_draft(
    session: AsyncSession,
    principal: Principal,
    config: DraftsConfig,
    capability: Capability,
    stem: str,
    body: NotebookDraftSubmit,
    now: datetime,
) -> NotebookDraft:
    _require_author(principal)
    found = config.resolve()
    await _lock(session, f"{DRAFT_BRANCH_PREFIX}/{principal.user_id}/{capability.value}")
    draft = await _mine(found, principal, capability)
    try:
        held = await asyncio.to_thread(_held, found, draft)
    except DraftGitError:
        raise unavailable(
            "The content repository is not available", "repository_unavailable"
        ) from None
    _stale(held, draft, body.head_commit_sha, body.content_sha256)
    if held.state is NotebookDraftState.SUBMITTED:
        return await _deploy_submitted(session, principal, found, draft, held, stem, body, now)
    return await _submit_open(session, principal, found, draft, held, stem, body, now)


@dataclass(frozen=True)
class _Prepared:
    main_head: str
    changes: dict[str, tuple[str, bytes] | None]
    """Content path to ``(mode, data)``, or ``None`` when removed."""


def _prepare(found: Drafts, draft: Draft, held: Held) -> _Prepared:
    """Every check before anything is written (blocking). An open draft without its
    worktree has no saved files: refused as unchanged."""
    git = found.git
    saved = held.saved
    if saved is None:
        raise conflict("The draft has no saved files: open it again", "draft_unchanged")
    if saved.problems:
        problems: dict[str, JsonValue] = {k: v for k, v in sorted(saved.problems.items())}
        raise conflict(
            "The draft holds files that cannot be submitted", "draft_invalid", problems=problems
        )
    if not held.changed:
        raise conflict("The draft changes nothing", "draft_unchanged")
    if not saved.files:
        raise conflict("The draft removes the whole capability folder", "draft_empty")
    folder = files.folder_of(draft.capability)
    tree = git.tree(draft.head, folder)
    changes: dict[str, tuple[str, bytes] | None] = {}
    for path in held.changed:
        data = saved.files.get(path)
        if data is None:
            changes[path] = None
            continue
        base = tree.get(path)
        mode = base.mode if base is not None and base.mode in ("100644", "100755") else "100644"
        changes[path] = (mode, data)
    main_head = git.content_head()
    if not git.is_ancestor(draft.head, main_head):
        raise conflict("The draft does not start from the content branch", "draft_diverged")
    moved: set[str] = set()
    if main_head != draft.head:
        renames = git.renames(draft.head, main_head, folder)
        tiered = is_tiered(p.removeprefix(f"{folder}/") for p in git.tree(main_head, folder))
        changes = follow_moves(changes, renames, f"{folder}/", tiered=tiered)
        renamed = set(renames) | set(renames.values())
        moved = git.changed(draft.head, main_head, folder) - renamed
    overlap = sorted(moved & set(changes))
    if overlap:
        paths: list[JsonValue] = list(overlap[:50])
        raise conflict(
            "The content branch changed the same files since the draft started",
            "draft_conflict",
            paths=paths,
        )
    _check_content(found, draft.capability, main_head, changes)
    return _Prepared(main_head, changes)


def follow_moves(
    changes: Mapping[str, tuple[str, bytes] | None],
    renames: Mapping[str, str],
    prefix: str,
    *,
    tiered: bool,
) -> dict[str, tuple[str, bytes] | None]:
    """FT-012: a draft opened before the move changes the files where they are now. A file
    the content branch only renamed since (git's exact rename) takes its new path; a new
    notebook at the flat path goes into its kind's folder once the branch is moved. Any
    other change stays where the draft made it (a real conflict stays one)."""
    found: dict[str, tuple[str, bytes] | None] = {}
    for path, change in changes.items():
        target = renames.get(path)
        if target is None and tiered and path.startswith(prefix):
            relative = path.removeprefix(prefix)
            planned = tier_moves([relative]).get(relative)
            target = None if planned is None else prefix + planned
        found[target or path] = change
    return found


def _check_content(
    found: Drafts,
    capability: Capability,
    main_head: str,
    changes: Mapping[str, tuple[str, bytes] | None],
) -> None:
    """The sync's own rules on the content branch with the draft applied: anything it would
    refuse there that it does not refuse already is ``draft_refused``."""
    try:
        before_files, refused = read_files(found.repository, main_head)
    except RepositoryError:
        raise unavailable(
            "The content repository is not available", "repository_unavailable"
        ) from None
    prefix = files.folder_of(capability) + "/"
    folder = dict(before_files.get(capability, {}))
    for path, change in changes.items():
        relative = path.removeprefix(prefix)
        if change is None:
            folder.pop(relative, None)
        else:
            folder[relative] = change[1]
    after_files = {**before_files, capability: folder}
    history = not any(is_tiered(found_files) for found_files in before_files.values())
    before = {
        r.model_dump_json()
        for r in snapshot_of(main_head, before_files, refused, history=history).all_refused()
    }
    new: list[NotebookSyncRefused] = [
        r
        for r in snapshot_of("draft", after_files, refused, history=history).all_refused()
        if r.model_dump_json() not in before
        and (r.path.startswith(prefix) or r.path == CAPABILITIES_FOLDER)
    ]
    if new:
        listed: list[JsonValue] = [
            {"path": r.path, "reason": r.reason.value, "requestNames": list(r.request_names)}
            for r in new[:50]
        ]
        raise conflict("The sync would refuse the draft", "draft_refused", refused=listed)


def _trailers(draft: Draft, assisted: list[AssistantId]) -> list[str]:
    trailers = [f"{DRAFT_TRAILER}: {draft.branch}"]
    return trailers + [f"{ASSISTED_TRAILER}: {ASSISTANT_NAMES[a]}" for a in assisted]


def _identity(found: Drafts, principal: Principal) -> Identity:
    domains = found.flows.author_domains
    if not domains:
        raise unavailable("No author domain is configured", "no_author_domain")
    email = f"{principal.user_id}@{sorted(d.lower() for d in domains)[0]}"
    if author_login(email, domains) != principal.user_id:
        raise conflict("The user id cannot be a commit author", "draft_author_invalid")
    return Identity(name=principal.user_id, email=email)


def _commit(
    found: Drafts, draft: Draft, prepared: _Prepared, trailers: list[str], who: Identity
) -> str:
    """Write the commit, then move the content branch and the draft branch (each only
    from the value it was checked at)."""
    git = found.git
    commit = git.commit_files(
        prepared.main_head, prepared.changes, f"Notebook draft {draft.branch}", trailers, who
    )
    if not git.move(f"refs/heads/{git.branch}", commit, prepared.main_head):
        raise conflict("The content branch moved: submit again", "content_moved")
    git.move(f"refs/heads/{draft.branch}", commit, draft.head)
    return commit


def _undo(found: Drafts, draft: Draft, prepared: _Prepared, commit: str) -> None:
    git = found.git
    git.move(f"refs/heads/{git.branch}", prepared.main_head, commit)
    git.move(f"refs/heads/{draft.branch}", draft.head, commit)


def _close_worktree(found: Drafts, draft: Draft) -> None:
    files.remove(found.root, draft.folder)
    found.git.prune_worktrees()


def _remove_folder(found: Drafts, draft: Draft, step: str) -> None:
    """The step's one irreversible change, after its commit (blocking). Its failure
    changes no state (see the module docstring): it is logged, the step still stands. The
    worktree is unregistered first, so the state changes even if the folder stays."""
    try:
        found.git.unregister_worktree(draft.folder)
        _close_worktree(found, draft)
    except (DraftGitError, OSError):
        log.warning("notebook_draft_folder_kept", step=step, branch=draft.branch)


async def _submit_open(
    session: AsyncSession,
    principal: Principal,
    found: Drafts,
    draft: Draft,
    held: Held,
    stem: str,
    body: NotebookDraftSubmit,
    now: datetime,
) -> NotebookDraft:
    """The saved files become one commit of the person, then the real sync. The draft is
    frozen afterwards: its saved files are in the commit, so its folder goes."""
    try:
        prepared = await asyncio.to_thread(_prepare, found, draft, held)
    except DraftGitError:
        raise unavailable(
            "The content repository is not available", "repository_unavailable"
        ) from None
    locked = await session.scalar(
        text("SELECT pg_try_advisory_xact_lock(:k)"), {"k": sync.SYNC_LOCK}
    )
    if not locked:
        raise conflict("A sync is running", "sync_running")
    who = _identity(found, principal)
    try:
        commit = await asyncio.to_thread(
            _commit, found, draft, prepared, _trailers(draft, list(body.assisted_by)), who
        )
    except DraftGitError:
        raise unavailable(
            "The content repository is not available", "repository_unavailable"
        ) from None
    submitted = Draft(
        draft.branch, draft.user_id, draft.capability, draft.opened_on, commit, draft.folder
    )
    async with _undone_if_failed(
        lambda: _undo(found, draft, prepared, commit), "submit", draft.branch
    ):
        result = await sync.sync(
            session, principal, found.repository, found.flows, found.content, now
        )
        versions = [
            r
            for r in result.registered
            if r.commit_sha == commit and r.notebook_id.startswith(f"{draft.capability.value}/")
        ]
        registered: list[JsonValue] = [
            {"notebookId": r.notebook_id, "version": r.version} for r in versions
        ]
        changed: list[JsonValue] = list(held.changed[:MAX_DRAFT_PATHS])
        assisted: list[JsonValue] = [a.value for a in body.assisted_by]
        _emit(
            session,
            principal,
            AUDIT_NOTEBOOK_DRAFT_SUBMITTED,
            draft.capability,
            stem,
            {
                "branch": draft.branch,
                "baseCommitSha": draft.head,
                "commitSha": commit,
                "contentSha256": files.content_sha256(held.blobs),
                "changedPaths": changed,
                "assistedBy": assisted,
                "registered": registered,
                "note": body.note,
            },
            justification=body.justification,
        )
        await session.flush()
        frozen = await asyncio.to_thread(_held_submitted, found, submitted)
        view = await _view(session, found, submitted, principal, frozen)
        await session.commit()
    await asyncio.to_thread(_remove_folder, found, submitted, "submit")
    return view


async def _deploy_submitted(
    session: AsyncSession,
    principal: Principal,
    found: Drafts,
    draft: Draft,
    held: Held,
    stem: str,
    body: NotebookDraftSubmit,
    now: datetime,
) -> NotebookDraft:
    """The notebook's version at the submit's commit into TEST, through the deploy route's
    own code (``NotebookDeploy``): its checks, its refusals, its audit record. When the
    branch cannot be removed, the draft stays open to the next try and the deploy is rolled
    back with the request."""
    notebook = await require(session, draft.capability, stem)
    shown = next(
        (
            v
            for v in await views.versions_of(session, notebook, found.repository)
            if v.commit_sha == draft.head
        ),
        None,
    )
    if shown is None:
        raise conflict("The draft did not change this notebook", "notebook_unchanged")
    deployed = await lifecycle.deploy(
        session,
        principal,
        found.flows,
        found.content,
        draft.capability,
        stem,
        shown.version,
        NotebookDeploy(
            commit_sha=draft.head,
            notebook_sha256=shown.notebook_sha256,
            justification=body.justification,
            note=body.note,
        ),
        found.repository,
        now,
    )
    view = await _view(session, found, draft, principal, held, state=NotebookDraftState.IN_TEST)
    ref = f"refs/heads/{draft.branch}"
    if not await asyncio.to_thread(found.git.delete, ref, draft.head):
        raise unavailable("The draft cannot be closed", "repository_unavailable")
    async with _undone_if_failed(
        lambda: found.git.move(ref, draft.head, None), "deploy", draft.branch
    ):
        await session.commit()
    return view.model_copy(
        update={
            "versions": [
                NotebookVersionRef(
                    notebook_id=deployed.notebook_id,
                    version=deployed.version,
                    commit_sha=deployed.commit_sha,
                )
            ]
        }
    )


async def discard_draft(
    session: AsyncSession,
    principal: Principal,
    config: DraftsConfig,
    capability: Capability,
    stem: str,
    body: NotebookDraftDiscard,
) -> NotebookDraft:
    """Discard the caller's draft. The branch goes first (a ref, put back if the database
    does not record the discard); the worktree folder, which holds the saved files, only
    once the discard is committed."""
    _require_author(principal)
    found = config.resolve()
    await _lock(session, f"{DRAFT_BRANCH_PREFIX}/{principal.user_id}/{capability.value}")
    draft = await _mine(found, principal, capability)
    try:
        held = await asyncio.to_thread(_held, found, draft)
    except DraftGitError:
        raise unavailable(
            "The content repository is not available", "repository_unavailable"
        ) from None
    _stale(held, draft, body.head_commit_sha, body.content_sha256)
    view = await _view(session, found, draft, principal, held, state=NotebookDraftState.DISCARDED)
    ref = f"refs/heads/{draft.branch}"
    if not await asyncio.to_thread(found.git.delete, ref, draft.head):
        raise unavailable("The draft cannot be removed", "repository_unavailable")
    async with _undone_if_failed(
        lambda: found.git.move(ref, draft.head, None), "discard", draft.branch
    ):
        await ensure_caller(session, principal)
        changed: list[JsonValue] = list(held.changed[:MAX_DRAFT_PATHS])
        _emit(
            session,
            principal,
            AUDIT_NOTEBOOK_DRAFT_DISCARDED,
            capability,
            stem,
            {
                "branch": draft.branch,
                "headCommitSha": draft.head,
                "state": held.state.value,
                "changedPaths": changed,
            },
        )
        await session.flush()
        await session.commit()
    await asyncio.to_thread(_remove_folder, found, draft, "discard")
    return view


__all__ = [
    "Drafts",
    "DraftsConfig",
    "discard_draft",
    "drafts_of",
    "list_drafts",
    "open_draft",
    "submit_draft",
]
