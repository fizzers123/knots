"""The matrix editor's writer (CF-031): plumbing only, ``config/<domain>/*.yaml`` only, the
author is the person and the committer the API, a moved branch is refused, traversal and
symlinks are refused, and the GitLab stub never reaches the network."""

import os
import subprocess
import uuid
from collections.abc import Mapping
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path

import pytest
from knots.repository import LocalGitRepository, RepositoryError
from knots.repository_writer import (
    COMMITTER_NAME,
    FileChange,
    GitLabMergeRequestWriter,
    Identity,
    LocalGitWriter,
    NothingChangedError,
    PathRefusedError,
    Proposal,
    StaleBaseError,
    UnconfiguredGitLabTransport,
    check_writable_path,
)

AT = datetime(2026, 11, 10, 9, 0, tzinfo=UTC)
ADMIN = Identity("Admin One", "admin1@privatbank.example")
API = Identity(COMMITTER_NAME, "knots-api@privatbank.example")
ROLES = "config/rbac/roles.yaml"
ATTRIBUTES = "config/rbac/attributes.yaml"


def git(root: Path, *args: str, stdin: bytes | None = None) -> str:
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(root),
        "GIT_AUTHOR_NAME": "a",
        "GIT_AUTHOR_EMAIL": "admin2@privatbank.example",
        "GIT_COMMITTER_NAME": "a",
        "GIT_COMMITTER_EMAIL": "admin2@privatbank.example",
        "GIT_CONFIG_NOSYSTEM": "1",
    }
    done = subprocess.run(  # noqa: S603 - fixed argv
        ["git", "-C", str(root), *args],  # noqa: S607 - git from the test's PATH
        capture_output=True,
        env=env,
        check=True,
        input=stdin,
    )
    return done.stdout.decode().strip()


def commit(root: Path, files: Mapping[str, bytes]) -> str:
    for name, data in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    git(root, "add", "-A")
    git(root, "commit", "-q", "-m", "change")
    return git(root, "rev-parse", "HEAD")


@pytest.fixture
def root(tmp_path: Path) -> Path:
    path = tmp_path / "repo"
    path.mkdir()
    git(path, "init", "-q", "-b", "main")
    return path


def proposal(
    base: str, changes: Mapping[str, bytes], message: str = "Grant hr to Insider Risk"
) -> Proposal:
    return Proposal(
        base_commit=base,
        changes=tuple(FileChange(p, d) for p, d in changes.items()),
        message=message,
        author=ADMIN,
        proposal_id=str(uuid.UUID(int=7)),
        at=AT,
    )


def writer(root: Path) -> LocalGitWriter:
    return LocalGitWriter(root, branch="main", committer=API)


def test_commits_as_the_person_by_the_api_and_moves_the_branch(root: Path) -> None:
    """The working copy and the index are untouched: plumbing only."""
    base = commit(root, {ROLES: b"roles v1\n", "flows/triage/flow.ipynb": b"{}", "x.md": b"x"})
    (root / ROLES).write_bytes(b"a working copy edit is never committed\n")
    written = writer(root).propose(proposal(base, {ATTRIBUTES: b"attributes v2\n"}))
    assert written.merge_request_iid is None
    assert git(root, "rev-parse", "refs/heads/main") == written.commit_sha
    assert git(root, "log", "-1", "--format=%an|%ae|%cn|%ce|%P", written.commit_sha) == (
        f"Admin One|admin1@privatbank.example|knots-api|knots-api@privatbank.example|{base}"
    )
    message = git(root, "log", "-1", "--format=%B", written.commit_sha)
    assert message == f"Grant hr to Insider Risk\n\nKNOTS-Proposal: {uuid.UUID(int=7)}"
    changed = git(
        root, "diff-tree", "-r", "--name-only", "--no-commit-id", base, written.commit_sha
    )
    assert changed.splitlines() == [ATTRIBUTES]
    reader = LocalGitRepository(root)
    assert reader.read_path(written.commit_sha, ATTRIBUTES) == b"attributes v2\n"
    assert reader.read_path(written.commit_sha, ROLES) == b"roles v1\n"
    assert (root / ROLES).read_bytes() == b"a working copy edit is never committed\n"
    assert not (root / ATTRIBUTES).exists()


def test_a_branch_that_moved_is_refused_not_overwritten(root: Path) -> None:
    base = commit(root, {ROLES: b"v1\n"})
    head = commit(root, {ROLES: b"v2 by git\n"})
    with pytest.raises(StaleBaseError) as refused:
        writer(root).propose(proposal(base, {ROLES: b"v2 by the editor\n"}))
    assert refused.value.head == head
    assert git(root, "rev-parse", "refs/heads/main") == head


def test_unchanged_documents_are_refused(root: Path) -> None:
    base = commit(root, {ROLES: b"v1\n"})
    with pytest.raises(NothingChangedError):
        writer(root).propose(proposal(base, {ROLES: b"v1\n"}))
    assert git(root, "rev-parse", "refs/heads/main") == base


@pytest.mark.parametrize(
    "path",
    [
        "flows/triage/flow.ipynb",
        "flows/triage/flow.yaml",
        "connectors/defender-xdr/definition.yaml",
        "config/rbac/tests/four-eyes.yaml",
        "config/rbac/../../flows/triage/flow.yaml",
        "config/../flows/x.yaml",
        "config/rbac/./roles.yaml",
        "/config/rbac/roles.yaml",
        "config/rbac/roles.yml",
        "config/rbac/Roles.yaml",
        "config/rbac/.git.yaml",
        "config//roles.yaml",
        "config/rbac/rоles.yaml",  # noqa: RUF001 - a Cyrillic look-alike is refused
        "README.md",
        ".git/config",
    ],
)
def test_only_documents_below_config_are_written(root: Path, path: str) -> None:
    base = commit(root, {ROLES: b"v1\n"})
    with pytest.raises(PathRefusedError):
        check_writable_path(path)
    with pytest.raises(PathRefusedError):
        writer(root).propose(proposal(base, {path: b"x\n"}))
    assert git(root, "rev-parse", "refs/heads/main") == base


def _symlink_commit(root: Path, link: str, target: str) -> str:
    blob = git(root, "hash-object", "-w", "--stdin", stdin=target.encode())
    git(root, "update-index", "--add", "--cacheinfo", f"120000,{blob},{link}")
    git(root, "commit", "-q", "-m", "a symlink")
    return git(root, "rev-parse", "HEAD")


def test_a_symlinked_folder_or_file_is_refused(root: Path) -> None:
    commit(root, {"flows/triage/roles.yaml": b"a flow file\n"})
    base = _symlink_commit(root, "config/rbac", "../flows/triage")
    with pytest.raises(PathRefusedError):
        writer(root).propose(proposal(base, {ROLES: b"through the link\n"}))
    assert git(root, "rev-parse", "refs/heads/main") == base

    other = root.parent / "other"
    other.mkdir()
    git(other, "init", "-q", "-b", "main")
    commit(other, {ATTRIBUTES: b"v1\n"})
    base = _symlink_commit(other, ROLES, "../../flows/triage/flow.ipynb")
    with pytest.raises(PathRefusedError):
        writer(other).propose(proposal(base, {ROLES: b"through the link\n"}))
    assert git(other, "rev-parse", "refs/heads/main") == base


def test_a_symlinked_config_root_is_refused(root: Path) -> None:
    commit(root, {"flows/rbac/roles.yaml": b"a flow file\n"})
    base = _symlink_commit(root, "config", "flows")
    with pytest.raises(PathRefusedError):
        writer(root).propose(proposal(base, {ROLES: b"through the link\n"}))


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("message", "two\nlines"),
        ("message", " padded "),
        ("message", ""),
        ("proposal_id", "../x"),
        ("base_commit", "main"),
        ("base_commit", "--all"),
    ],
)
def test_bad_input_never_reaches_git(root: Path, field: str, value: str) -> None:
    base = commit(root, {ROLES: b"v1\n"})
    good = proposal(base, {ROLES: b"v2\n"})
    bad = {
        "message": replace(good, message=value),
        "proposal_id": replace(good, proposal_id=value),
        "base_commit": replace(good, base_commit=value),
    }[field]
    with pytest.raises(RepositoryError):
        writer(root).propose(bad)
    assert git(root, "rev-parse", "refs/heads/main") == base


@pytest.mark.parametrize(
    ("name", "email"),
    [
        ("Admin\nGIT_DIR=/tmp", "admin1@privatbank.example"),
        ("Admin <root>", "admin1@privatbank.example"),
        ("Admin", "admin1@privatbank.example>\nx"),
        ("Admin", "Admin1@privatbank.example"),
        ("Admin", "admin1@privatbank..example"),
    ],
)
def test_identities_that_could_break_a_header_are_refused(name: str, email: str) -> None:
    with pytest.raises(RepositoryError):
        Identity(name, email)


def test_the_committer_is_always_the_api(root: Path) -> None:
    with pytest.raises(RepositoryError):
        LocalGitWriter(root, branch="main", committer=ADMIN)
    with pytest.raises(RepositoryError):
        LocalGitWriter(root, branch="--upload-pack=x", committer=API)


class RecordingTransport:
    def __init__(self) -> None:
        self.calls: list[tuple[str, Mapping[str, object]]] = []

    def post(self, path: str, body: Mapping[str, object]) -> Mapping[str, object]:
        self.calls.append((path, body))
        if path.endswith("/repository/commits"):
            return {"id": "a" * 40}
        return {"iid": 12}


def test_the_gitlab_stub_opens_a_merge_request_through_its_transport() -> None:
    transport = RecordingTransport()
    stub = GitLabMergeRequestWriter(
        project_id=42,
        target_branch="main",
        existing_paths=frozenset({ROLES}),
        transport=transport,
    )
    written = stub.propose(proposal("b" * 40, {ROLES: b"v2\n", ATTRIBUTES: b"new\n"}))
    assert (written.commit_sha, written.merge_request_iid) == ("a" * 40, 12)
    (commit_path, commit_body), (mr_path, mr_body) = transport.calls
    assert commit_path == "/projects/42/repository/commits"
    assert commit_body["start_sha"] == "b" * 40
    assert commit_body["author_email"] == "admin1@privatbank.example"
    assert commit_body["branch"] == f"knots/proposal-{uuid.UUID(int=7)}"
    actions = commit_body["actions"]
    assert isinstance(actions, list)
    assert [(a["action"], a["file_path"]) for a in actions] == [
        ("update", ROLES),
        ("create", ATTRIBUTES),
    ]
    assert mr_path == "/projects/42/merge_requests"
    assert mr_body["source_branch"] == commit_body["branch"]
    assert mr_body["target_branch"] == "main"


def test_the_gitlab_stub_refuses_what_the_local_writer_refuses() -> None:
    stub = GitLabMergeRequestWriter(42, "main", frozenset(), RecordingTransport())
    with pytest.raises(PathRefusedError):
        stub.propose(proposal("b" * 40, {"flows/triage/flow.yaml": b"x"}))


def test_the_default_gitlab_transport_never_reaches_the_network() -> None:
    stub = GitLabMergeRequestWriter(42, "main", frozenset(), UnconfiguredGitLabTransport())
    with pytest.raises(RepositoryError):
        stub.propose(proposal("b" * 40, {ROLES: b"v2\n"}))
