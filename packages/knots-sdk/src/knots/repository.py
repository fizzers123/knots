"""Where flow code lives: a git repository behind the ``FlowRepository`` interface.

KNOTS reads git only through this interface (ADR 0011). The only implementation today is
:class:`LocalGitRepository`: a local git repository at a configured path, read with
plain ``git`` commands, never a working copy (everything is read from a commit). A GitLab
implementation can replace it later; it would also give a verified pusher or signed
commits, which the local mock cannot (it trusts the author git records).

Layout: ``<subdir>/<flow id>/flow.ipynb`` and ``<subdir>/<flow id>/test_flow.py``.

The same repository holds versioned configuration (ADR 0017, ``config/<domain>/``). The
:class:`ContentRepository` interface reads any file of the repository at a commit by its
path (``read_path``), lists the files of a folder at a commit and the commits that touch
it, and the commits a version adds over another by ancestry (``contributing_commits``, for
four-eyes); :class:`LocalGitRepository` implements both interfaces. ``FlowRepository`` is
unchanged.

Platform code: the API and the worker use it, a flow never does (``knots.notebook`` keeps
it out of notebooks, and the sandbox cannot start ``git``).
"""

import os
import re
import subprocess
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Final, Protocol

NOTEBOOK: Final = "flow.ipynb"
TEST: Final = "test_flow.py"
FLOW_ID: Final = re.compile(r"^[a-z][a-z0-9_-]{1,63}$")
COMMIT: Final = re.compile(r"^[0-9a-f]{40}([0-9a-f]{24})?$")
CONTENT_PATH: Final = re.compile(r"^[a-z][a-z0-9_-]{0,63}(/[a-z0-9][a-z0-9_.-]{0,99}){0,8}$")
"""A path of the content repository: ASCII, lower case, no ``..``, at most nine levels."""
MAX_LISTED: Final = 1000
BRANCH: Final = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_/-]*(\.[A-Za-z0-9_/-]+)*$")
MAX_BLOB: Final = 2 * 1024 * 1024
GIT_TIMEOUT_SECONDS: Final = 15


class RepositoryError(RuntimeError):
    """The repository cannot be read. The message never contains file content."""


@dataclass(frozen=True)
class Commit:
    sha: str
    author_email: str
    committed_at: datetime


class FlowRepository(Protocol):
    @property
    def branch(self) -> str: ...

    def head(self) -> str:
        """The commit the branch points to."""
        ...

    def flow_ids(self, commit: str) -> list[str]:
        """Flows at ``commit``: folders with both ``flow.ipynb`` and ``test_flow.py``."""
        ...

    def commits(self, flow_id: str) -> list[Commit]:
        """Commits on the branch that change the flow's notebook or test, oldest first."""
        ...

    def read(self, commit: str, flow_id: str, name: str) -> bytes:
        """``flow.ipynb`` or ``test_flow.py`` of the flow as it is at ``commit``."""
        ...


class ContentRepository(Protocol):
    """Any versioned content of the repository (ADR 0017): files read by path at a commit,
    never from a working copy. Paths match :data:`CONTENT_PATH`."""

    @property
    def branch(self) -> str: ...

    def head(self) -> str:
        """The commit the branch points to."""
        ...

    def path_commits(self, folder: str) -> list[Commit]:
        """Commits on the branch that change anything under ``folder``, oldest first."""
        ...

    def contributing_commits(self, commit: str, since: str | None, folder: str) -> list[Commit]:
        """Commits that change anything under ``folder``, reachable from ``commit`` and not
        from ``since``, oldest first: by **ancestry**, never by date, with the full history
        (a side branch merged later counts). When ``since`` is ``None``, unknown or not an
        ancestor of ``commit``, every commit reachable from ``commit`` counts (fail
        closed)."""
        ...

    def list_paths(self, commit: str, folder: str) -> list[str]:
        """Every file under ``folder`` at ``commit`` (recursive, sorted, full paths)."""
        ...

    def read_path(self, commit: str, path: str) -> bytes:
        """The file at ``path`` as it is at ``commit`` (at most 2 MiB)."""
        ...


def check_content_path(path: str) -> str:
    """``path`` if it is a valid content path, else :class:`RepositoryError`."""
    if not CONTENT_PATH.match(path) or ".." in path:
        msg = "invalid content path"
        raise RepositoryError(msg)
    return path


def flow_path(subdir: str, flow_id: str) -> str:
    return f"{subdir}/{flow_id}/"


class LocalGitRepository:
    """A local git repository, read with ``git`` (no shell, minimal environment)."""

    def __init__(self, root: Path | str, *, branch: str = "main", subdir: str = "flows") -> None:
        if not BRANCH.match(branch) or ".." in branch:
            msg = "invalid branch name"
            raise RepositoryError(msg)
        if not re.fullmatch(r"[a-z][a-z0-9_-]{0,63}", subdir):
            msg = "invalid flow folder"
            raise RepositoryError(msg)
        self.root = Path(root)
        self._branch = branch
        self.subdir = subdir

    @property
    def branch(self) -> str:
        return self._branch

    def _git(self, *args: str) -> bytes:
        done = self._run(*args)
        if done.returncode != 0:
            raise RepositoryError(f"git {args[0]} failed")
        return done.stdout

    def _run(self, *args: str) -> subprocess.CompletedProcess[bytes]:
        """Run git on the repository. The configured repository may belong to another user
        (a read-only mount in a container), so it is marked safe, and nothing in its config
        may run a command: no fsmonitor, no hooks."""
        env = {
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
                    *args,
                ],
                capture_output=True,
                env=env,
                timeout=GIT_TIMEOUT_SECONDS,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as error:
            raise RepositoryError(f"git failed: {type(error).__name__}") from None
        return done

    def _check_commit(self, commit: str) -> str:
        if not COMMIT.match(commit):
            msg = "invalid commit id"
            raise RepositoryError(msg)
        return commit

    def head(self) -> str:
        sha = self._git("rev-parse", "--verify", f"refs/heads/{self._branch}^{{commit}}")
        return self._check_commit(sha.decode().strip())

    def flow_ids(self, commit: str) -> list[str]:
        self._check_commit(commit)
        listing = self._git("ls-tree", "-r", "--name-only", commit, "--", f"{self.subdir}/")
        files: dict[str, set[str]] = {}
        for line in listing.decode(errors="replace").splitlines():
            parts = line.split("/")
            if len(parts) == 3 and parts[0] == self.subdir and parts[2] in (NOTEBOOK, TEST):
                files.setdefault(parts[1], set()).add(parts[2])
        return sorted(
            flow for flow, names in files.items() if FLOW_ID.match(flow) and len(names) == 2
        )

    def commits(self, flow_id: str) -> list[Commit]:
        if not FLOW_ID.match(flow_id):
            msg = "invalid flow id"
            raise RepositoryError(msg)
        base = flow_path(self.subdir, flow_id)
        out = self._git(
            "log",
            "--reverse",
            "--format=%H%x1f%ae%x1f%cI",
            f"refs/heads/{self._branch}",
            "--",
            base + NOTEBOOK,
            base + TEST,
        )
        found: list[Commit] = []
        for line in out.decode(errors="replace").splitlines():
            sha, email, when = [*line.split("\x1f"), "", ""][:3]
            try:
                found.append(Commit(self._check_commit(sha), email, datetime.fromisoformat(when)))
            except (RepositoryError, ValueError):
                continue
        return found

    def read(self, commit: str, flow_id: str, name: str) -> bytes:
        self._check_commit(commit)
        if not FLOW_ID.match(flow_id) or name not in (NOTEBOOK, TEST):
            msg = "invalid flow file"
            raise RepositoryError(msg)
        spec = f"{commit}:{flow_path(self.subdir, flow_id)}{name}"
        size = self._git("cat-file", "-s", spec).decode().strip()
        if not size.isdigit() or int(size) > MAX_BLOB:
            msg = "flow file too large"
            raise RepositoryError(msg)
        return self._git("cat-file", "blob", spec)

    def _log(self, *paths: str) -> list[Commit]:
        return self._parse_log(
            self._git(
                "log",
                "--reverse",
                "--format=%H%x1f%ae%x1f%cI",
                f"refs/heads/{self._branch}",
                "--",
                *paths,
            )
        )

    def _parse_log(self, out: bytes) -> list[Commit]:
        found: list[Commit] = []
        for line in out.decode(errors="replace").splitlines():
            sha, email, when = [*line.split("\x1f"), "", ""][:3]
            try:
                found.append(Commit(self._check_commit(sha), email, datetime.fromisoformat(when)))
            except (RepositoryError, ValueError):
                continue
        return found

    def path_commits(self, folder: str) -> list[Commit]:
        return self._log(check_content_path(folder) + "/")

    def _is_ancestor(self, ancestor: str, commit: str) -> bool:
        """``git merge-base --is-ancestor``: exit 0 is yes; 1 (no) and any error (an
        unknown commit) are no, so the caller counts every commit (fail closed)."""
        return self._run("merge-base", "--is-ancestor", ancestor, commit).returncode == 0

    def contributing_commits(self, commit: str, since: str | None, folder: str) -> list[Commit]:
        self._check_commit(commit)
        path = check_content_path(folder) + "/"
        revisions = [commit]
        if since is not None and self._is_ancestor(self._check_commit(since), commit):
            revisions.append(f"^{since}")
        return self._parse_log(
            self._git(
                "log",
                "--reverse",
                "--full-history",
                "--format=%H%x1f%ae%x1f%cI",
                *revisions,
                "--",
                path,
            )
        )

    def list_paths(self, commit: str, folder: str) -> list[str]:
        self._check_commit(commit)
        prefix = check_content_path(folder) + "/"
        listing = self._git("ls-tree", "-r", "--name-only", commit, "--", prefix)
        paths = [
            line
            for line in listing.decode(errors="replace").splitlines()
            if line.startswith(prefix) and CONTENT_PATH.match(line) and ".." not in line
        ]
        if len(paths) > MAX_LISTED:
            msg = "too many files in the folder"
            raise RepositoryError(msg)
        return sorted(paths)

    def read_path(self, commit: str, path: str) -> bytes:
        self._check_commit(commit)
        spec = f"{commit}:{check_content_path(path)}"
        kind = self._git("cat-file", "-t", spec).decode().strip()
        if kind != "blob":
            msg = "not a file"
            raise RepositoryError(msg)
        size = self._git("cat-file", "-s", spec).decode().strip()
        if not size.isdigit() or int(size) > MAX_BLOB:
            msg = "content file too large"
            raise RepositoryError(msg)
        return self._git("cat-file", "blob", spec)


_LOGIN: Final = re.compile(r"^[a-z][a-z0-9_.-]{1,63}$")


def author_login(email: str, domains: frozenset[str]) -> str | None:
    """The KNOTS login of a commit author ``<login>@<domain>`` for an allowed domain, or
    ``None``. The local mock trusts the address git records; a GitLab implementation
    maps the verified pusher instead."""
    login, _, domain = email.strip().lower().rpartition("@")
    if domain not in {d.lower() for d in domains} or not _LOGIN.match(login):
        return None
    return login
