"""The local git implementation of ``FlowRepository``: commits, authors, files at a commit."""

import os
import subprocess
from pathlib import Path

import pytest
from knots.repository import LocalGitRepository, RepositoryError, author_login


def git(root: Path, *args: str, email: str = "admin1@privatbank.example") -> str:
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(root),
        "GIT_AUTHOR_NAME": "a",
        "GIT_AUTHOR_EMAIL": email,
        "GIT_COMMITTER_NAME": "a",
        "GIT_COMMITTER_EMAIL": email,
    }
    done = subprocess.run(["git", "-C", str(root), *args], capture_output=True, env=env, check=True)  # noqa: S603, S607 - fixed git argv
    return done.stdout.decode().strip()


@pytest.fixture
def root(tmp_path: Path) -> Path:
    git(tmp_path, "init", "-q", "-b", "main")
    return tmp_path


def commit(root: Path, files: dict[str, bytes], email: str = "admin1@privatbank.example") -> str:
    for name, data in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    git(root, "add", "-A", email=email)
    git(root, "commit", "-q", "-m", "change", email=email)
    return git(root, "rev-parse", "HEAD")


def test_commits_of_a_flow_and_its_files_at_each_commit(root: Path) -> None:
    first = commit(root, {"flows/alpha/flow.ipynb": b"v1", "flows/alpha/test_flow.py": b"t1"})
    commit(root, {"flows/beta/flow.ipynb": b"only a notebook", "README.md": b"x"})
    second = commit(root, {"flows/alpha/test_flow.py": b"t2"}, email="admin2@privatbank.example")
    repo = LocalGitRepository(root)
    head = repo.head()
    assert head == second
    assert repo.flow_ids(head) == ["alpha"]
    commits = repo.commits("alpha")
    assert [(c.sha, c.author_email) for c in commits] == [
        (first, "admin1@privatbank.example"),
        (second, "admin2@privatbank.example"),
    ]
    assert repo.read(first, "alpha", "test_flow.py") == b"t1"
    assert repo.read(second, "alpha", "test_flow.py") == b"t2"
    (root / "flows/alpha/flow.ipynb").write_bytes(b"a local edit never runs")
    assert repo.read(second, "alpha", "flow.ipynb") == b"v1"


def test_bad_input_never_reaches_git(root: Path) -> None:
    commit(root, {"flows/alpha/flow.ipynb": b"v1", "flows/alpha/test_flow.py": b"t1"})
    repo = LocalGitRepository(root)
    head = repo.head()
    for args in [
        ("HEAD", "alpha", "flow.ipynb"),
        (head, "../etc", "flow.ipynb"),
        (head, "alpha", "passwd"),
    ]:
        with pytest.raises(RepositoryError):
            repo.read(*args)
    with pytest.raises(RepositoryError):
        repo.commits("--all")
    with pytest.raises(RepositoryError):
        LocalGitRepository(root, branch="--upload-pack=x")
    with pytest.raises(RepositoryError):
        LocalGitRepository(root, branch="feature").head()
    with pytest.raises(RepositoryError):
        LocalGitRepository(root / "missing").head()


def test_authors_map_to_logins_in_the_bank_domains_only() -> None:
    domains = frozenset({"privatbank.example"})
    assert author_login("Admin1@PrivatBank.example", domains) == "admin1"
    assert author_login("admin1@elsewhere.example", domains) is None
    assert author_login("not an address", domains) is None
    assert author_login("x@privatbank.example", domains) is None


def dated(root: Path, *args: str, email: str = "admin1@privatbank.example", when: str) -> str:
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(root),
        "GIT_AUTHOR_NAME": "a",
        "GIT_AUTHOR_EMAIL": email,
        "GIT_COMMITTER_NAME": "a",
        "GIT_COMMITTER_EMAIL": email,
        "GIT_AUTHOR_DATE": when,
        "GIT_COMMITTER_DATE": when,
    }
    done = subprocess.run(["git", "-C", str(root), *args], capture_output=True, env=env, check=True)  # noqa: S603, S607 - fixed git argv
    return done.stdout.decode().strip()


def dated_commit(root: Path, name: str, data: bytes, *, email: str, when: str) -> str:
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    dated(root, "add", "-A", email=email, when=when)
    dated(root, "commit", "-q", "-m", "change", email=email, when=when)
    return dated(root, "rev-parse", "HEAD", when=when)


def test_contributors_follow_ancestry_not_dates(root: Path) -> None:
    """A side branch dated before the PROD commit and merged after it is a contribution
    of the version, although a date-ordered log lists it before PROD."""
    dated_commit(
        root,
        "config/rbac/roles.yaml",
        b"v0",
        email="admin1@privatbank.example",
        when="2026-01-01T10:00:00Z",
    )
    dated(root, "checkout", "-q", "-b", "side", when="2026-01-01T10:00:00Z")
    side = dated_commit(
        root,
        "config/rbac/approvals.yaml",
        b"side",
        email="admin3@privatbank.example",
        when="2026-01-02T10:00:00Z",
    )
    dated(root, "checkout", "-q", "main", when="2026-01-03T10:00:00Z")
    prod = dated_commit(
        root,
        "config/rbac/roles.yaml",
        b"prod",
        email="admin1@privatbank.example",
        when="2026-01-03T10:00:00Z",
    )
    dated(
        root,
        "merge",
        "-q",
        "--no-ff",
        "-m",
        "merge",
        "side",
        email="admin1@privatbank.example",
        when="2026-01-04T10:00:00Z",
    )
    head = dated_commit(
        root,
        "config/rbac/roles.yaml",
        b"v2",
        email="admin1@privatbank.example",
        when="2026-01-05T10:00:00Z",
    )
    repo = LocalGitRepository(root)
    order = [c.sha for c in repo.path_commits("config/rbac")]
    assert order.index(side) < order.index(prod), "the date order hides the side branch"
    found = repo.contributing_commits(head, prod, "config/rbac")
    assert side in [c.sha for c in found]
    assert prod not in [c.sha for c in found]
    assert "admin3@privatbank.example" in {c.author_email for c in found}


def test_contributors_count_every_commit_without_a_known_ancestor(root: Path) -> None:
    first = commit(root, {"config/rbac/roles.yaml": b"v1"}, email="admin3@privatbank.example")
    head = commit(root, {"config/rbac/roles.yaml": b"v2"})
    git(root, "checkout", "-q", "--orphan", "other")
    stranger = commit(root, {"config/rbac/roles.yaml": b"x"})
    git(root, "checkout", "-q", "main")
    repo = LocalGitRepository(root)
    every = [first, head]
    assert [c.sha for c in repo.contributing_commits(head, None, "config/rbac")] == every
    assert [c.sha for c in repo.contributing_commits(head, stranger, "config/rbac")] == every
    assert [c.sha for c in repo.contributing_commits(head, "f" * 40, "config/rbac")] == every
    assert [c.sha for c in repo.contributing_commits(head, first, "config/rbac")] == [head]
    with pytest.raises(RepositoryError):
        repo.contributing_commits("--all", first, "config/rbac")
    with pytest.raises(RepositoryError):
        repo.contributing_commits(head, "--all", "config/rbac")
    with pytest.raises(RepositoryError):
        repo.contributing_commits(head, first, "../config")
