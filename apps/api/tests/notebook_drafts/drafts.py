"""Draft steps as the edit page drives them, and what a test reads back from git."""

import os
import subprocess
from pathlib import Path

import httpx
from notebooks.conftest import JUSTIFICATION, Repo
from notebooks.content import DET

Json = dict[str, object]


def nb(stem: str, capability: str = "detection") -> str:
    return f"/capabilities/{capability}/notebooks/{stem}"


async def open_draft(client: httpx.AsyncClient, stem: str) -> Json:
    response = await client.post(f"{nb(stem)}/draft")
    assert response.status_code == 200, response.text
    found: Json = response.json()
    return found


async def listed(client: httpx.AsyncClient, stem: str) -> list[Json]:
    response = await client.get(f"{nb(stem)}/drafts")
    assert response.status_code == 200, response.text
    found: list[Json] = response.json()
    return found


async def current(client: httpx.AsyncClient, stem: str, user: str) -> Json:
    [found] = [d for d in await listed(client, stem) if d["userId"] == user]
    return found


async def submit(
    client: httpx.AsyncClient,
    stem: str,
    view: Json,
    *,
    assisted: bool = False,
    **overrides: object,
) -> httpx.Response:
    body: Json = {
        "headCommitSha": view["headCommitSha"],
        "contentSha256": view["contentSha256"],
        "justification": JUSTIFICATION,
        "note": "draft change",
    }
    if assisted:
        body["assistedBy"] = ["claude"]
    body.update(overrides)
    return await client.post(f"{nb(stem)}/draft/submit", json=body)


async def discard(client: httpx.AsyncClient, stem: str, view: Json) -> httpx.Response:
    body = {"headCommitSha": view["headCommitSha"], "contentSha256": view["contentSha256"]}
    return await client.post(f"{nb(stem)}/draft/discard", json=body)


def only_version(view: Json) -> tuple[str, int, str]:
    """The one version a submit registered: notebook id, number and commit."""
    refs = view["versions"]
    assert isinstance(refs, list)
    [ref] = refs
    assert isinstance(ref, dict)
    notebook, number, commit = ref["notebookId"], ref["version"], ref["commitSha"]
    assert isinstance(notebook, str)
    assert isinstance(number, int)
    assert isinstance(commit, str)
    return notebook, number, commit


def folder(drafts_dir: Path, view: Json) -> Path:
    """The capability folder the editor edits."""
    workspace = view["workspace"]
    assert isinstance(workspace, str)
    return drafts_dir / workspace


def save(drafts_dir: Path, view: Json, relative: str, data: bytes) -> None:
    """What the editor does on save: write the worktree's file."""
    target = folder(drafts_dir, view) / relative
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(data)


def git(repo: Repo, *args: str) -> str:
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "GIT_CONFIG_NOSYSTEM": "1"}
    done = subprocess.run(  # noqa: S603 - fixed argv
        ["git", "-C", str(repo.path), *args],  # noqa: S607 the git of PATH
        capture_output=True,
        env={**env, "HOME": str(repo.path)},
        check=True,
    )
    return done.stdout.decode().strip()


def blob(repo: Repo, commit: str, path: str) -> bytes:
    done = subprocess.run(  # noqa: S603 - fixed argv
        ["git", "-C", str(repo.path), "cat-file", "blob", f"{commit}:{path}"],  # noqa: S607 the git of PATH
        capture_output=True,
        env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(repo.path)},
        check=True,
    )
    return done.stdout


def has_object(repo: Repo, oid: str) -> bool:
    done = subprocess.run(  # noqa: S603 - fixed argv
        ["git", "-C", str(repo.path), "cat-file", "-e", oid],  # noqa: S607 the git of PATH
        capture_output=True,
        env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(repo.path)},
        check=False,
    )
    return done.returncode == 0


def bare_repository(path: Path, config: str) -> None:
    """A repository the editor could make, whose config runs ``config``'s commands."""
    subprocess.run(["git", "init", "-q", "--bare", str(path)], check=True)  # noqa: S603, S607 the git of PATH, fixed arguments
    with (path / "config").open("a") as found:
        found.write(config)


def script(path: Path, text: str) -> None:
    path.write_text(f"#!/bin/sh\n{text}\n")
    path.chmod(0o700)


def relink(path: Path, target: Path) -> None:
    """Move ``path`` to ``target`` and leave a link to it in its place."""
    path.rename(target)
    path.symlink_to(target, target_is_directory=True)


def entries(path: Path) -> list[str]:
    return sorted(p.name for p in path.iterdir())


def main_head(repo: Repo) -> str:
    return git(repo, "rev-parse", "refs/heads/main")


def checkout_main(repo: Repo) -> None:
    """The fixture's working copy follows ``main`` again after a submit moved the branch."""
    git(repo, "reset", "-q", "--hard", "main")


def branches(repo: Repo) -> list[str]:
    listing = git(repo, "for-each-ref", "--format=%(refname:strip=2)", "refs/heads/draft/")
    return [line for line in listing.splitlines() if line]


def reason(response: httpx.Response) -> str:
    found = response.json()["details"]["reason"]
    assert isinstance(found, str)
    return found


NOTEBOOK_FILE = "bronze/bronze-defender-xdr.ipynb"
"""FT-012: a notebook lies in its kind's folder."""
NOTEBOOK_PATH = f"{DET}/{NOTEBOOK_FILE}"
