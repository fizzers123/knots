"""The draft operations on the configured content repository, with plain ``git``.

Drafts are plain git: a branch ``draft/<user>/<capability>-<date>`` and a worktree of it
(ADR 0022 E3), so a later promotion redesign around git keeps them as they are. Only the
configured content repository (``VIBESOAR_FLOWS_REPOSITORY``) is written, never the KNOTS
source tree (``service.drafts_of``).

``git`` runs through ``knots.repository.LocalGitRepository`` (a fixed argv, no shell, a
minimal environment, no system or user configuration, ``core.fsmonitor`` off, hooks
off), the library the sync reads with: no module of the API starts a process itself
(ADR 0018 K4, ``tests/connector_runtime/test_no_sandbox.py``). Every command is argv only,
without standard input or extra environment.

**The worktree is the editor's.** Its files, and its ``.git`` file that points back to
the repository, can be changed by whoever uses the editor. So no git command here ever
runs *in* the worktree or lets git discover a repository from it: every command runs with
``-C <repository>``; the one that writes files into a new worktree names its git
directory (inside the repository, ``<common>/worktrees/<name>``) and its work tree
explicitly. Filters are bypassed when hashing (``--no-filters``). The worktree's files are
read by ``workspace.py``, never by git. A commit's tree is built in a private index of a
scratch git directory in the API's temporary folder, never in a worktree's index.
"""

import re
import shutil
import tempfile
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from knots.repository import COMMIT, LocalGitRepository, RepositoryError

_TREE_LINE: Final = re.compile(
    r"^(?P<mode>[0-7]{6}) (?P<type>blob|tree|commit) (?P<oid>[0-9a-f]+)$"
)
_EXTRA: Final = ("-c", "protocol.allow=never", "-c", "gc.auto=0", "-c", "core.symlinks=true")


class DraftGitError(RuntimeError):
    """A git command failed. The message never contains file content or a path."""


@dataclass(frozen=True)
class TreeEntry:
    mode: str
    type: str
    oid: str


@dataclass(frozen=True)
class Identity:
    """Author and committer of a draft's commit: the person, as the sync maps them."""

    name: str
    email: str


class ContentGit(LocalGitRepository):
    """Writes for drafts to the local content repository (its root and content branch)."""

    def __init__(self, root: Path, branch: str) -> None:
        super().__init__(root.resolve(), branch=branch)

    def run(
        self,
        *args: str,
        git_dir: Path | None = None,
        work_tree: Path | None = None,
        check: bool = True,
    ) -> bytes:
        """``git`` with ``args``; ``git_dir`` and ``work_tree`` are named explicitly when
        given. ``None`` on failure when ``check`` is off."""
        location: list[str] = []
        if git_dir is not None:
            location.append(f"--git-dir={git_dir}")
        if work_tree is not None:
            location += ["-c", f"safe.directory={work_tree}", f"--work-tree={work_tree}"]
        try:
            done = self._run(*_EXTRA, *location, *args)
        except RepositoryError:
            raise DraftGitError("git failed") from None
        if done.returncode != 0:
            if check:
                raise DraftGitError(f"git {args[0]} failed")
            return b""
        return done.stdout

    def ok(self, *args: str) -> bool:
        try:
            return self._run(*_EXTRA, *args).returncode == 0
        except RepositoryError:
            return False

    def out(self, *args: str, git_dir: Path | None = None) -> str:
        return self.run(*args, git_dir=git_dir).decode(errors="replace").strip()

    def object_format(self) -> str:
        value = self.run("rev-parse", "--show-object-format", check=False).decode().strip()
        if value in ("", "sha1"):
            return "sha1"
        if value != "sha256":
            msg = "unknown object format"
            raise DraftGitError(msg)
        return value

    def commit_of(self, ref: str) -> str | None:
        sha = self.run("rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}", check=False)
        value = sha.decode().strip()
        return value if COMMIT.match(value) else None

    def content_head(self) -> str:
        sha = self.commit_of(f"refs/heads/{self.branch}")
        if sha is None:
            msg = "the content branch has no commit"
            raise DraftGitError(msg)
        return sha

    def is_ancestor(self, ancestor: str, commit: str) -> bool:
        return self.ok("merge-base", "--is-ancestor", ancestor, commit)

    def valid_branch(self, name: str) -> bool:
        return self.ok("check-ref-format", f"refs/heads/{name}")

    def branches(self, prefix: str) -> dict[str, str]:
        """``refs/heads/<prefix>...`` by branch name: their commits."""
        listing = self.out(
            "for-each-ref", "--format=%(refname:strip=2)%00%(objectname)", f"refs/heads/{prefix}"
        )
        found: dict[str, str] = {}
        for line in listing.splitlines():
            name, _, sha = line.partition("\x00")
            if COMMIT.match(sha):
                found[name] = sha
        return found

    def tree(self, commit: str, folder: str) -> dict[str, TreeEntry]:
        """Every entry under ``folder/`` at ``commit``, by full path."""
        listing = self.run("ls-tree", "-r", "-z", "--full-tree", commit, "--", f"{folder}/")
        found: dict[str, TreeEntry] = {}
        for item in listing.decode(errors="replace").split("\x00"):
            if not item:
                continue
            head, _, path = item.partition("\t")
            match = _TREE_LINE.match(head)
            if match is None or not path.startswith(f"{folder}/"):
                continue
            found[path] = TreeEntry(match["mode"], match["type"], match["oid"])
        return found

    def changed(self, old: str, new: str, folder: str) -> set[str]:
        """Files under ``folder/`` that differ between two commits."""
        listing = self.run(
            "diff-tree", "-r", "-z", "--name-only", "--no-renames", old, new, "--", f"{folder}/"
        )
        return {p for p in listing.decode(errors="replace").split("\x00") if p}

    def trailers(self, commit: str) -> list[tuple[str, str]]:
        """The commit message's trailers, ``(key, value)`` in order."""
        parsed = self.out("log", "-1", "--format=%(trailers:only,unfold)", commit)
        found: list[tuple[str, str]] = []
        for line in parsed.splitlines():
            key, _, value = line.partition(":")
            if value.strip():
                found.append((key.strip(), value.strip()))
        return found

    def commit_files(
        self,
        parent: str,
        changes: Mapping[str, tuple[str, bytes] | None],
        subject: str,
        trailers: list[str],
        who: Identity,
    ) -> str:
        """A commit on ``parent`` whose tree is ``parent``'s with ``changes`` applied (path
        to ``(mode, data)``, or ``None`` to remove).

        The blobs are written from files of a private scratch folder; the tree is built in
        the index of a scratch git directory there that shares the repository's objects
        (``commondir``, as a worktree's git directory does), so no worktree's index is
        ever used and nothing is registered."""
        common = self.common_dir()
        with tempfile.TemporaryDirectory(prefix="knots-draft-") as scratch:
            base = Path(scratch)
            git_dir, empty = base / "git", base / "empty"
            git_dir.mkdir()
            empty.mkdir()
            (git_dir / "commondir").write_text(f"{common}\n")
            (git_dir / "HEAD").write_text(f"{parent}\n")
            entries: list[tuple[str, str, str] | str] = []
            for number, (path, change) in enumerate(sorted(changes.items())):
                if change is None:
                    entries.append(path)
                    continue
                data_file = base / f"blob-{number}"
                data_file.write_bytes(change[1])
                oid = self.out("hash-object", "-w", "--no-filters", str(data_file))
                entries.append((change[0], oid, path))
            self.run("read-tree", parent, git_dir=git_dir, work_tree=empty)
            for entry in entries:
                if isinstance(entry, str):
                    self.run(
                        "update-index",
                        "--force-remove",
                        "--",
                        entry,
                        git_dir=git_dir,
                        work_tree=empty,
                    )
                else:
                    mode, oid, path = entry
                    self.run(
                        "update-index",
                        "--add",
                        "--cacheinfo",
                        f"{mode},{oid},{path}",
                        git_dir=git_dir,
                        work_tree=empty,
                    )
            tree = self.out("write-tree", git_dir=git_dir)
        sha = self.out(
            "-c",
            f"user.name={who.name}",
            "-c",
            f"user.email={who.email}",
            "commit-tree",
            tree,
            "-p",
            parent,
            "-m",
            subject,
            "-m",
            "\n".join(trailers),
        )
        if not COMMIT.match(sha):
            msg = "commit-tree gave no commit"
            raise DraftGitError(msg)
        return sha

    def renames(self, old: str, new: str, folder: str) -> dict[str, str]:
        """Exact renames under ``folder/`` between two commits (``R100``: the same blob at
        a new path), old path to new path (FT-012: an editor draft opened before the move)."""
        listing = self.run(
            "diff-tree",
            "-r",
            "-z",
            "--name-status",
            "--find-renames=100%",
            old,
            new,
            "--",
            f"{folder}/",
        )
        items = [p for p in listing.decode(errors="replace").split("\x00") if p]
        found: dict[str, str] = {}
        index = 0
        while index < len(items):
            status = items[index]
            if status[:1] in ("R", "C"):
                if status == "R100" and index + 2 < len(items):
                    found[items[index + 1]] = items[index + 2]
                index += 3
            else:
                index += 2
        return found

    def commit_renames(
        self,
        parent: str,
        folder: str,
        renames: Mapping[str, str],
        subject: str,
        trailers: list[str],
        who: Identity,
    ) -> str:
        """A commit on ``parent`` that only renames files under ``folder/`` (old path to new
        path): the same blobs and modes at the new paths, nothing else (FT-012's move)."""
        tree = self.tree(parent, folder)
        common = self.common_dir()
        with tempfile.TemporaryDirectory(prefix="knots-move-") as scratch:
            base = Path(scratch)
            git_dir, empty = base / "git", base / "empty"
            git_dir.mkdir()
            empty.mkdir()
            (git_dir / "commondir").write_text(f"{common}\n")
            (git_dir / "HEAD").write_text(f"{parent}\n")
            self.run("read-tree", parent, git_dir=git_dir, work_tree=empty)
            for old, new in sorted(renames.items()):
                entry = tree.get(old)
                if entry is None or entry.type != "blob" or new in tree:
                    msg = "a rename names no file, or a file that exists"
                    raise DraftGitError(msg)
                self.run(
                    "update-index", "--force-remove", "--", old, git_dir=git_dir, work_tree=empty
                )
                self.run(
                    "update-index",
                    "--add",
                    "--cacheinfo",
                    f"{entry.mode},{entry.oid},{new}",
                    git_dir=git_dir,
                    work_tree=empty,
                )
            written = self.out("write-tree", git_dir=git_dir)
        sha = self.out(
            "-c",
            f"user.name={who.name}",
            "-c",
            f"user.email={who.email}",
            "commit-tree",
            written,
            "-p",
            parent,
            "-m",
            subject,
            "-m",
            "\n".join(trailers),
        )
        if not COMMIT.match(sha):
            msg = "commit-tree gave no commit"
            raise DraftGitError(msg)
        return sha

    def move(self, ref: str, new: str, old: str | None) -> bool:
        """``update-ref`` with the old value checked (``None``: the ref must not exist)."""
        expected = "0" * len(new) if old is None else old
        return self.ok("update-ref", "-m", "knots notebook draft", ref, new, expected)

    def delete(self, ref: str, old: str) -> bool:
        return self.ok("update-ref", "-d", ref, old)

    def common_dir(self) -> Path:
        value = Path(self.out("rev-parse", "--git-common-dir"))
        return value if value.is_absolute() else (self.root / value).resolve()

    def admin_dir(self, workspace: Path) -> Path | None:
        """The worktree's git directory inside the repository (``<common>/worktrees/<n>``),
        found from the repository's side: its ``gitdir`` file names ``<workspace>/.git``."""
        expected = str(workspace / ".git")
        folder = self.common_dir() / "worktrees"
        if not folder.is_dir():
            return None
        for candidate in sorted(folder.iterdir()):
            gitdir = candidate / "gitdir"
            try:
                if gitdir.is_file() and gitdir.read_text().strip() == expected:
                    return candidate
            except OSError:
                continue
        return None

    def add_worktree(self, workspace: Path, branch: str, folder: str) -> None:
        """``workspace`` as a worktree of ``branch`` with only ``folder/`` checked out."""
        self.run("worktree", "add", "--no-checkout", str(workspace), branch)
        admin = self.admin_dir(workspace)
        if admin is None:
            msg = "the new worktree is not registered"
            raise DraftGitError(msg)
        self.run(
            "checkout",
            f"refs/heads/{branch}",
            "--",
            f"{folder}/",
            git_dir=admin,
            work_tree=workspace,
        )

    def prune_worktrees(self) -> None:
        self.run("worktree", "prune")

    def unregister_worktree(self, workspace: Path) -> None:
        """Forget ``workspace`` as a worktree from the repository's side: its git directory
        (``<common>/worktrees/<n>``) goes, as ``worktree prune`` drops a stale one, whether
        or not the folder can be removed. Nothing in the folder is read or followed."""
        admin = self.admin_dir(workspace)
        if admin is not None:
            shutil.rmtree(admin)


__all__ = ["ContentGit", "DraftGitError", "Identity", "TreeEntry"]
