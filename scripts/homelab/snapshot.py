"""The demo snapshot of the homelab kit (GP-010): checks around backup and restore.

``make homelab-snapshot`` is ``make homelab-backup`` into a fixed place, and ``make
homelab-demo-ready`` is ``make homelab-restore`` of it with the mock world planted again.
The shell scripts do the work with Docker; this file holds the decisions they share, so
they can be tested without a stack:

- ``plan``: the live plan of the reset (``var/live-plan.json``) is finished and nothing in
  it failed, so the snapshot holds a demo state and the mock world can be planted again at
  the same times;
- ``verify``: a backup directory is complete (dump, volumes, summary, checksums; for a
  snapshot also the plan), holds nothing else, and every archive reads to its end (the
  gzip trailer's CRC and length included);
- ``install``: a verified new snapshot replaces the old one only once it is in place;
- ``installation``: whether a backup comes from this installation (same compose project
  and host name), which decides whose secrets a restore keeps;
- ``compare``: the work items of the backup are unchanged after a restore (a digest of
  their ids, states, priorities, teams, assignees and classifications).

Standard library only (it runs before ``make setup``). Output names files, ids, counts and
statuses only, never a record value or a secret.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import os
import shutil
import sys
import tarfile
import zlib
from collections.abc import Sequence
from pathlib import Path

VOLUMES = ("dev-secrets", "mock-world-admin", "scenario-db-secrets", "caddy-data")
"""The volumes ``backup.sh`` saves: tokens, the scenario database's secrets, Caddy's CA."""
CONTENT_VOLUMES = ("content-repo", "editor-drafts")
"""The volumes ``backup.sh`` saves when the stack has them, with the database on any
installation: the content repository the database's versions name (NB-060b) and the draft
worktrees its draft branches name (NB-060c). Older backups have neither."""
PLAN = "live-plan.json"
"""The live plan of the reset, saved with a backup when there is one."""
SECRET_FILES = ("demo-users.txt", "demo-totp.txt")
"""The demo users' passwords and one-time code seeds (copies in every backup)."""
FINAL_STATUSES = frozenset({"verified", "waiting-operator"})
"""Plan items in these statuses are done (``vibesoar_demo_stories.live.plan``)."""
SUMMARY_KEYS = ("tickets", "audit_records", "audit_head", "tickets_digest")
CHECKSUMS = "SHA256SUMS"
OPTIONAL = (PLAN, "flows-repo.tar.gz", *(f"volume-{v}.tar.gz" for v in CONTENT_VOLUMES))
"""What a backup may hold besides the required parts (always under its checksums)."""


def parse_env(text: str) -> dict[str, str]:
    """``KEY=VALUE`` lines as ``init.py`` writes them; single quotes are taken literally."""
    values: dict[str, str] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] == "'":
            value = value[1:-1]
        values[key.strip()] = value
    return values


def parse_summary(text: str) -> dict[str, str]:
    """``dbsummary.sh``'s lines: ``<key> <value>``."""
    values: dict[str, str] = {}
    for raw in text.splitlines():
        key, _, value = raw.strip().partition(" ")
        if key:
            values[key] = value.strip()
    return values


def plan_problems(path: Path) -> list[str]:
    """Why the plan does not describe a finished demo reset (empty: it does)."""
    try:
        data: object = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return [f"no live plan {path.name}: run make homelab-reset first"]
    except (OSError, ValueError):
        return [f"{path.name} cannot be read"]
    if not isinstance(data, dict):
        return [f"{path.name} is not a live plan"]
    items = data.get("items")
    if not isinstance(items, list) or not items:
        return [f"{path.name} has no items"]
    problems: list[str] = []
    if not data.get("finishedAt"):
        problems.append("the reset did not finish (no finishedAt)")
    for item in items:
        if not isinstance(item, dict):
            problems.append("an item is not an object")
            continue
        status = item.get("status")
        if status not in FINAL_STATUSES:
            name = item.get("ticketId") or item.get("createdTicketId") or item.get("seedTicketId")
            problems.append(f"{name}: {status}")
    return problems


def plan_stories(path: Path) -> int:
    """How many items of the plan have a story world to plant."""
    data = json.loads(path.read_text(encoding="utf-8"))
    return sum(1 for i in data["items"] if isinstance(i, dict) and i.get("storyId"))


def _checksums(directory: Path) -> tuple[dict[str, str], list[str]]:
    sums: dict[str, str] = {}
    problems: list[str] = []
    try:
        lines = (directory / CHECKSUMS).read_text(encoding="utf-8").splitlines()
    except OSError:
        return {}, ["SHA256SUMS is missing"]
    for line in lines:
        digest, _, name = line.strip().partition("  ")
        name = name.removeprefix("./")
        if len(digest) != 64 or not name or "/" in name:
            problems.append("SHA256SUMS has a malformed line")
            continue
        sums[name] = digest
    return sums, problems


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _archive_problem(path: Path) -> str | None:
    """Read the whole gzip tar: a truncated or corrupt archive fails here, not at restore.

    The tar's end marker comes before the end of the gzip stream (tar's padding, then the
    trailer with the CRC and the length), so after the members the rest of the stream is
    read too: gzip checks its trailer only at its end.
    """
    try:
        with gzip.open(path, "rb") as stream:
            with tarfile.open(fileobj=stream, mode="r:") as archive:
                for _ in archive:
                    pass
            while stream.read(1 << 20):
                pass
    except (OSError, tarfile.TarError, EOFError, zlib.error):
        return f"{path.name} cannot be read to its end"
    return None


def verify(directory: Path, *, snapshot: bool) -> list[str]:
    """What is wrong with a backup directory (empty: nothing). ``snapshot``: also the plan.

    What the checksums name must be there: a lost archive is not an older backup. Nothing
    else may be there: restore.sh would ignore it, so a part it does not know fails closed.
    """
    if not directory.is_dir():
        return [f"{directory} is not a directory"]
    problems: list[str] = []
    required = [
        "vibesoar.dump",
        "summary.txt",
        "env.homelab",
        *SECRET_FILES,
        *(f"volume-{v}.tar.gz" for v in VOLUMES),
    ]
    if snapshot:
        required.append(PLAN)
    sums, malformed = _checksums(directory)
    known = {*required, PLAN, *OPTIONAL, CHECKSUMS}
    named_optional = [n for n in sums if n in known and n not in required]
    problems += [
        f"{n} is missing" for n in (*required, *named_optional) if not (directory / n).is_file()
    ]
    problems += malformed
    problems += [
        f"SHA256SUMS names {n}, which is not part of a backup" for n in sums if n not in known
    ]
    problems += [
        f"{p.name} is not part of a backup"
        for p in sorted(directory.iterdir())
        if p.name not in known or not p.is_file() or p.is_symlink()
    ]
    covered = ["vibesoar.dump", *(f"volume-{v}.tar.gz" for v in VOLUMES)]
    covered += [n for n in OPTIONAL if (directory / n).is_file()]
    for name in covered:
        path = directory / name
        if not path.is_file():
            continue
        if name not in sums:
            problems.append(f"{name} has no checksum")
        elif _sha256(path) != sums[name]:
            problems.append(f"{name}: checksum does not match")
        if name.endswith(".tar.gz") and (problem := _archive_problem(path)):
            problems.append(problem)
    if (directory / "vibesoar.dump").is_file() and (
        directory / "vibesoar.dump"
    ).stat().st_size == 0:
        problems.append("vibesoar.dump is empty")
    if (directory / "summary.txt").is_file():
        summary = parse_summary((directory / "summary.txt").read_text(encoding="utf-8"))
        problems += [f"summary.txt has no {key}" for key in SUMMARY_KEYS if not summary.get(key)]
    if snapshot and (directory / PLAN).is_file():
        problems += [f"live plan: {p}" for p in plan_problems(directory / PLAN)]
    return problems


def install(new: Path, target: Path) -> None:
    """Put the verified ``new`` directory at ``target``; the old one goes only after that.

    Both live in one parent directory, so every step is a rename. If the last rename
    fails, the old snapshot is put back.
    """
    if not new.is_dir():
        msg = f"{new} is not a directory"
        raise FileNotFoundError(msg)
    if new.parent.resolve() != target.parent.resolve():
        msg = "the new snapshot must be next to the old one"
        raise ValueError(msg)
    old = target.with_name(f".{target.name}.old")
    if old.exists():
        shutil.rmtree(old)
    had_old = target.exists()
    if had_old:
        target.rename(old)
    try:
        new.rename(target)
    except OSError:
        if had_old:
            old.rename(target)
        raise
    if had_old:
        shutil.rmtree(old)


def installation(env: dict[str, str]) -> tuple[str, str]:
    """An installation is its compose project on its host name."""
    return env.get("KNOTS_COMPOSE_PROJECT", ""), env.get("KNOTS_HOSTNAME", "")


def same_installation(backup_env: Path, target_env: Path) -> bool:
    backup = installation(parse_env(backup_env.read_text(encoding="utf-8")))
    target = installation(parse_env(target_env.read_text(encoding="utf-8")))
    return all(backup) and backup == target


def same_files(first: Path, second: Path) -> bool:
    """Equal contents (compared by digest; neither file is printed)."""
    return first.is_file() and second.is_file() and _sha256(first) == _sha256(second)


def take_secret_files(backup: Path, secrets_dir: Path, *, stamp: str) -> list[str]:
    """Install the backup's demo users' passwords and seeds into ``secrets_dir`` (0600).

    A file that differs is kept next to it as ``<name>.before-restore-<stamp>`` (0600).
    Returns the names of the files that changed.
    """
    secrets_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    changed: list[str] = []
    for name in SECRET_FILES:
        source, current = backup / name, secrets_dir / name
        if not source.is_file():
            msg = f"the backup has no {name}"
            raise FileNotFoundError(msg)
        if same_files(source, current):
            continue
        if current.exists():
            current.rename(secrets_dir / f"{name}.before-restore-{stamp}")
        partial = secrets_dir / f".{name}.partial"
        fd = os.open(partial, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "wb") as out:
            out.write(source.read_bytes())
        partial.chmod(0o600)
        partial.replace(current)
        changed.append(name)
    return changed


def compare(backup: dict[str, str], now: dict[str, str]) -> list[str]:
    """How the restored database differs from the backup's summary (empty: it does not).

    The digest is taken over the work items up to the backup's newest one
    (``tickets_cutoff``); newer ones (live signals, canaries) are not the backup's.
    """
    problems: list[str] = []
    if not backup.get("tickets_digest"):
        return ["the backup's summary has no tickets_digest"]
    if now.get("tickets_digest") != backup["tickets_digest"]:
        problems.append("the backup's work items changed (state, priority, team or assignee)")
    if now.get("alembic") != backup.get("alembic"):
        problems.append("another schema version than the backup's")
    return problems


def _out(line: str) -> None:
    sys.stdout.write(line + "\n")


def _err(line: str) -> None:
    sys.stderr.write(f"homelab: {line}\n")


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0] if __doc__ else None)
    commands = parser.add_subparsers(dest="command", required=True)
    plan = commands.add_parser("plan", help="the live plan is finished, nothing failed")
    plan.add_argument("path", type=Path)
    check = commands.add_parser("verify", help="a backup directory is complete and readable")
    check.add_argument("directory", type=Path)
    check.add_argument("--snapshot", action="store_true", help="also the live plan")
    put = commands.add_parser("install", help="replace the snapshot TARGET by NEW")
    put.add_argument("new", type=Path)
    put.add_argument("target", type=Path)
    same = commands.add_parser("same-installation", help="exit 0 if BACKUP_ENV is this one")
    same.add_argument("backup_env", type=Path)
    same.add_argument("target_env", type=Path)
    secret = commands.add_parser("same-secrets", help="exit 0 if the demo users' files match")
    secret.add_argument("backup", type=Path)
    secret.add_argument("secrets_dir", type=Path)
    take = commands.add_parser("take-secrets", help="install the backup's demo users' files")
    take.add_argument("backup", type=Path)
    take.add_argument("secrets_dir", type=Path)
    take.add_argument("--stamp", required=True)
    cmp = commands.add_parser("compare", help="the backup's work items are unchanged")
    cmp.add_argument("backup_summary", type=Path)
    cmp.add_argument("now_summary", type=Path)
    count = commands.add_parser("stories", help="how many plan items have a world")
    count.add_argument("path", type=Path)
    args = parser.parse_args(argv)

    match args.command:
        case "plan":
            problems = plan_problems(args.path)
        case "verify":
            problems = verify(args.directory, snapshot=args.snapshot)
        case "install":
            install(args.new, args.target)
            return 0
        case "same-installation":
            return 0 if same_installation(args.backup_env, args.target_env) else 1
        case "same-secrets":
            return (
                0
                if all(same_files(args.backup / n, args.secrets_dir / n) for n in SECRET_FILES)
                else 1
            )
        case "take-secrets":
            for name in take_secret_files(args.backup, args.secrets_dir, stamp=args.stamp):
                _out(f"{name}: the backup's (the previous one: {name}.before-restore-{args.stamp})")
            return 0
        case "stories":
            _out(str(plan_stories(args.path)))
            return 0
        case _:
            problems = compare(
                parse_summary(args.backup_summary.read_text(encoding="utf-8")),
                parse_summary(args.now_summary.read_text(encoding="utf-8")),
            )
    for problem in problems:
        _err(problem)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
