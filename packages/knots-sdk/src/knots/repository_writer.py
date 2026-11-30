"""Writing versioned configuration: the commits of the matrix editor (ADR 0017 C2, CF-031).

The API reads the content repository through :mod:`knots.repository` and never writes it,
with one exception: the matrix editor, a deployment switch that is off by default
(``VIBESOAR_CONFIG_UI_EDITOR``). Only when it is on does the API create a writer of this
module; with it off the module is not even imported.

:class:`LocalGitWriter` commits to the local repository with **git plumbing only**
(``hash-object``, ``read-tree``, ``update-index``, ``write-tree``, ``commit-tree``,
``diff-tree``, ``update-ref``), argument lists and never a shell, and a minimal
environment. It never touches a working copy: the blobs, a tree built in a private index
file and the commit go into the object store, and the branch moves with a compare-and-swap
from the base commit the proposal was edited from, so a branch that moved meanwhile is
refused (:class:`StaleBaseError`) instead of overwritten.

What it may write is fixed here, not by the caller: documents ``config/<domain>/<name>.yaml``
(:data:`WRITABLE_PATH`), never ``flows/``, ``connectors/``, an access suite or anything
else. A path with ``..``, and a path whose folder or file is a symlink or a submodule in
the base tree, are refused (:class:`PathRefusedError`). The new commit is checked to change
exactly the given paths.

The author is the signed-in person; the committer is the API's identity (``knots-api``).
Sync maps the author back to the person (``VIBESOAR_FLOWS_AUTHOR_DOMAINS``), so the version
enters the life cycle like any commit: the author never promotes it.

:class:`GitLabMergeRequestWriter` is the stub for a GitLab repository: it would push the
change to a new branch and open a merge request (GitLab REST API v4) through an injected
:class:`GitLabTransport`. No transport talks to the network yet.
"""

import os
import re
import subprocess
import tempfile
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Final, Protocol
from urllib.parse import quote

from knots.repository import BRANCH, COMMIT, GIT_TIMEOUT_SECONDS, MAX_BLOB, RepositoryError

WRITABLE_ROOT: Final = "config"
WRITABLE_PATH: Final = re.compile(r"^config/[a-z][a-z0-9_-]{1,31}/[a-z0-9][a-z0-9_-]{0,63}\.yaml$")
"""A document of a configuration domain: ``config/<domain>/<name>.yaml``, nothing else."""
MAX_CHANGES: Final = 8
MAX_MESSAGE: Final = 500
COMMITTER_NAME: Final = "knots-api"
PROPOSAL_TRAILER: Final = "KNOTS-Proposal"
_NAME: Final = re.compile(r"^[^\x00-\x1f\x7f-\x9f<>]{1,100}$")
_EMAIL: Final = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}@[a-z0-9][a-z0-9.-]{0,252}$")
_MESSAGE: Final = re.compile(r"^[^\x00-\x1f\x7f-\x9f]{1,500}$")
_PROPOSAL_ID: Final = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_TREE: Final = "040000"
_FILE_MODES: Final = frozenset({"100644", "100755"})
_NEW_FILE_MODE: Final = "100644"


class StaleBaseError(RepositoryError):
    """The branch no longer points to the commit the proposal was edited from."""

    def __init__(self, head: str | None) -> None:
        super().__init__("the branch moved since the documents were loaded")
        self.head = head


class PathRefusedError(RepositoryError):
    """A path outside the writable documents, a traversal, a symlink or a submodule."""


class NothingChangedError(RepositoryError):
    """The proposal's files are already the files of the base commit."""


@dataclass(frozen=True)
class Identity:
    """A git identity. Names and addresses that could break a git header are refused."""

    name: str
    email: str

    def __post_init__(self) -> None:
        if not _NAME.match(self.name) or not _EMAIL.match(self.email) or ".." in self.email:
            msg = "invalid git identity"
            raise RepositoryError(msg)


@dataclass(frozen=True)
class FileChange:
    """One document as the proposal writes it (the whole file)."""

    path: str
    data: bytes


@dataclass(frozen=True)
class Proposal:
    base_commit: str
    changes: tuple[FileChange, ...]
    message: str
    """One paragraph; the writer adds the ``KNOTS-Proposal`` trailer."""
    author: Identity
    proposal_id: str
    at: datetime


@dataclass(frozen=True)
class ProposalWritten:
    commit_sha: str
    merge_request_iid: int | None = None
    """Set by a writer that opens a merge request instead of moving the branch."""


class ContentWriter(Protocol):
    def propose(self, proposal: Proposal) -> ProposalWritten:
        """Write ``proposal``; raises :class:`RepositoryError` (or a subclass)."""
        ...


def check_writable_path(path: str) -> str:
    """``path`` if the writer may write it, else :class:`PathRefusedError`."""
    parts = path.split("/")
    if (
        not WRITABLE_PATH.match(path)
        or ".." in path
        or parts[0] != WRITABLE_ROOT
        or any(part in ("", ".", "..") for part in parts)
    ):
        msg = "path outside the writable configuration documents"
        raise PathRefusedError(msg)
    return path


def check_proposal(proposal: Proposal) -> None:
    """Everything a writer checks before it touches the repository."""
    if not COMMIT.match(proposal.base_commit):
        msg = "invalid commit id"
        raise RepositoryError(msg)
    if not _MESSAGE.match(proposal.message) or proposal.message != proposal.message.strip():
        msg = "invalid commit message"
        raise RepositoryError(msg)
    if not _PROPOSAL_ID.match(proposal.proposal_id):
        msg = "invalid proposal id"
        raise RepositoryError(msg)
    if not 1 <= len(proposal.changes) <= MAX_CHANGES:
        msg = "a proposal changes one to eight documents"
        raise RepositoryError(msg)
    paths = [check_writable_path(change.path) for change in proposal.changes]
    if len(set(paths)) != len(paths):
        msg = "a document is changed once per proposal"
        raise RepositoryError(msg)
    if any(len(change.data) > MAX_BLOB for change in proposal.changes):
        msg = "document too large"
        raise RepositoryError(msg)


def commit_message(proposal: Proposal) -> str:
    return f"{proposal.message}\n\n{PROPOSAL_TRAILER}: {proposal.proposal_id}\n"


def _git_date(at: datetime) -> str:
    if at.tzinfo is None:
        msg = "the proposal time must be aware"
        raise RepositoryError(msg)
    return f"@{int(at.timestamp())} +0000"


class LocalGitWriter:
    """Commits proposals to a local git repository with plumbing commands only."""

    def __init__(self, root: Path | str, *, branch: str, committer: Identity) -> None:
        if not BRANCH.match(branch) or ".." in branch:
            msg = "invalid branch name"
            raise RepositoryError(msg)
        if committer.name != COMMITTER_NAME:
            msg = "the committer is the API"
            raise RepositoryError(msg)
        self.root = Path(root)
        self.branch = branch
        self.committer = committer

    @property
    def ref(self) -> str:
        return f"refs/heads/{self.branch}"

    def _git(
        self,
        *args: str,
        stdin: bytes | None = None,
        env: Mapping[str, str] | None = None,
    ) -> bytes:
        base = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_TERMINAL_PROMPT": "0",
            "LC_ALL": "C",
        }
        try:
            done = subprocess.run(  # noqa: S603 - fixed argv, no shell
                [  # noqa: S607 - git from the sanitized PATH
                    "git",
                    "-C",
                    str(self.root),
                    "-c",
                    f"safe.directory={self.root.resolve()}",
                    "-c",
                    "core.fsmonitor=false",
                    "-c",
                    "core.hooksPath=/dev/null",
                    "-c",
                    "core.quotepath=off",
                    "-c",
                    "commit.gpgSign=false",
                    *args,
                ],
                input=stdin,
                capture_output=True,
                env={**base, **(env or {})},
                timeout=GIT_TIMEOUT_SECONDS,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as error:
            raise RepositoryError(f"git failed: {type(error).__name__}") from None
        if done.returncode != 0:
            raise RepositoryError(f"git {args[0]} failed")
        return done.stdout

    def _sha(self, out: bytes) -> str:
        sha = out.decode(errors="replace").strip()
        if not COMMIT.match(sha):
            msg = "git returned no object id"
            raise RepositoryError(msg)
        return sha

    def head(self) -> str | None:
        try:
            return self._sha(self._git("rev-parse", "--verify", f"{self.ref}^{{commit}}"))
        except RepositoryError:
            return None

    def _entry_mode(self, commit: str, path: str) -> str | None:
        """The mode of ``path`` in the tree of ``commit``, or ``None`` when absent."""
        out = self._git("ls-tree", "-z", "--full-tree", commit, "--", path)
        for record in out.split(b"\0"):
            if not record:
                continue
            meta, _, name = record.partition(b"\t")
            if name.decode(errors="replace") == path:
                return meta.split(b" ", 1)[0].decode()
        return None

    def _check_tree(self, commit: str, path: str) -> None:
        """Every folder of ``path`` is a plain tree (or absent) and the file a plain blob
        (or absent) at ``commit``: never a symlink (``120000``) or a submodule."""
        parts = path.split("/")
        for depth in range(1, len(parts)):
            mode = self._entry_mode(commit, "/".join(parts[:depth]))
            if mode is not None and mode != _TREE:
                msg = "a folder of the path is not a plain folder"
                raise PathRefusedError(msg)
        mode = self._entry_mode(commit, path)
        if mode is not None and mode not in _FILE_MODES:
            msg = "the path is not a plain file"
            raise PathRefusedError(msg)

    def propose(self, proposal: Proposal) -> ProposalWritten:
        """Commit ``proposal`` on its base with plumbing only, then move the branch by
        compare and swap: only if it still points to the base."""
        check_proposal(proposal)
        if self.head() != proposal.base_commit:
            raise StaleBaseError(self.head())
        for change in proposal.changes:
            self._check_tree(proposal.base_commit, change.path)
        blobs = [
            self._sha(self._git("hash-object", "-w", "--no-filters", "--stdin", stdin=c.data))
            for c in proposal.changes
        ]
        with tempfile.TemporaryDirectory(prefix="knots-writer-") as scratch:
            index = {"GIT_INDEX_FILE": str(Path(scratch) / "index")}
            self._git("read-tree", proposal.base_commit, env=index)
            for change, blob in zip(proposal.changes, blobs, strict=True):
                self._git(
                    "update-index",
                    "--add",
                    "--cacheinfo",
                    f"{_NEW_FILE_MODE},{blob},{change.path}",
                    env=index,
                )
            tree = self._sha(self._git("write-tree", env=index))
        if tree == self._sha(self._git("rev-parse", f"{proposal.base_commit}^{{tree}}")):
            msg = "the documents are unchanged"
            raise NothingChangedError(msg)
        when = _git_date(proposal.at)
        identity = {
            "GIT_AUTHOR_NAME": proposal.author.name,
            "GIT_AUTHOR_EMAIL": proposal.author.email,
            "GIT_AUTHOR_DATE": when,
            "GIT_COMMITTER_NAME": self.committer.name,
            "GIT_COMMITTER_EMAIL": self.committer.email,
            "GIT_COMMITTER_DATE": when,
        }
        commit = self._sha(
            self._git(
                "commit-tree",
                tree,
                "-p",
                proposal.base_commit,
                "-F",
                "-",
                stdin=commit_message(proposal).encode(),
                env=identity,
            )
        )
        changed = self._git(
            "diff-tree", "-r", "-z", "--no-commit-id", "--name-only", proposal.base_commit, commit
        )
        touched = {p.decode(errors="replace") for p in changed.split(b"\0") if p}
        if not touched or not touched <= {c.path for c in proposal.changes}:
            msg = "the commit changes other paths"
            raise PathRefusedError(msg)
        try:
            self._git(
                "update-ref",
                "-m",
                f"{COMMITTER_NAME}: proposal {proposal.proposal_id}",
                self.ref,
                commit,
                proposal.base_commit,
            )
        except RepositoryError:
            raise StaleBaseError(self.head()) from None
        return ProposalWritten(commit_sha=commit)


class GitLabTransport(Protocol):
    """The GitLab REST API v4 as the writer needs it. The implementation holds the token
    (from the secrets provider) and the TLS settings; none exists yet."""

    def post(self, path: str, body: Mapping[str, object]) -> Mapping[str, object]: ...


class UnconfiguredGitLabTransport:
    """The only transport today: refuses, so the stub never reaches the network."""

    def post(self, path: str, body: Mapping[str, object]) -> Mapping[str, object]:
        msg = "no GitLab transport is configured"
        raise RepositoryError(msg)


@dataclass(frozen=True)
class GitLabMergeRequestWriter:
    """Stub: a proposal becomes a branch ``knots/proposal-<id>`` from the base commit and a
    merge request into the target branch. The version enters the life cycle when the merge
    request is merged and synced; GitLab's verified pusher replaces the trusted author
    address of the local mock (KT-N7)."""

    project_id: int
    target_branch: str
    existing_paths: frozenset[str]
    """Paths that exist at the base commit (an update), all others are created."""
    transport: GitLabTransport

    def requests(self, proposal: Proposal) -> list[tuple[str, dict[str, object]]]:
        """The two calls the writer makes, in order (pure, for review and tests)."""
        check_proposal(proposal)
        if self.project_id < 1 or not BRANCH.match(self.target_branch):
            msg = "invalid GitLab project or branch"
            raise RepositoryError(msg)
        branch = f"knots/proposal-{proposal.proposal_id}"
        project = quote(str(self.project_id), safe="")
        actions: list[dict[str, str]] = [
            {
                "action": "update" if change.path in self.existing_paths else "create",
                "file_path": change.path,
                "content": change.data.decode("utf-8"),
            }
            for change in proposal.changes
        ]
        commit: dict[str, object] = {
            "branch": branch,
            "start_sha": proposal.base_commit,
            "commit_message": commit_message(proposal),
            "author_name": proposal.author.name,
            "author_email": proposal.author.email,
            "actions": actions,
        }
        merge_request: dict[str, object] = {
            "source_branch": branch,
            "target_branch": self.target_branch,
            "title": proposal.message[:255],
            "remove_source_branch": True,
        }
        return [
            (f"/projects/{project}/repository/commits", commit),
            (f"/projects/{project}/merge_requests", merge_request),
        ]

    def propose(self, proposal: Proposal) -> ProposalWritten:
        (commit_path, commit_body), (mr_path, mr_body) = self.requests(proposal)
        created = self.transport.post(commit_path, commit_body)
        sha = created.get("id")
        if not isinstance(sha, str) or not COMMIT.match(sha):
            msg = "GitLab returned no commit"
            raise RepositoryError(msg)
        opened = self.transport.post(mr_path, mr_body)
        iid = opened.get("iid")
        if not isinstance(iid, int) or isinstance(iid, bool) or iid < 1:
            msg = "GitLab returned no merge request"
            raise RepositoryError(msg)
        return ProposalWritten(commit_sha=sha, merge_request_iid=iid)
