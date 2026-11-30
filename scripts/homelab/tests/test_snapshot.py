"""GP-010: the demo snapshot (make homelab-snapshot, make homelab-demo-ready).

The decisions of ``snapshot.py`` (a finished plan, a complete backup, the swap after the
check, whose secrets, unchanged work items) and how the scripts and the Makefile use them.
No value of a secret is ever printed by these tests.

``snapshot`` is scripts/homelab's, on the path through conftest.py (mypy: MYPYPATH).
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import re
import shutil
import stat
import subprocess
import tarfile
from dataclasses import dataclass
from pathlib import Path

import pytest
import snapshot

HERE = Path(__file__).resolve().parent
HOMELAB = HERE.parent
ROOT = HERE.parents[2]
MAKEFILE = ROOT / "Makefile"

SUMMARY = """tickets 312
audit_records 9001
audit_head 9001
audit_head_hash ab12
alembic 0042
tickets_cutoff 2026-11-01T18:00:00.000000Z
tickets_digest 0123456789abcdef0123456789abcdef
"""


def plan(*statuses: str, finished: bool = True) -> dict[str, object]:
    items = [
        {"position": n, "seedTicketId": f"SEC-INC-{48213 + n}", "storyId": f"s{n}", "status": s}
        for n, s in enumerate(statuses)
    ]
    return {
        "version": 1,
        "finishedAt": "2026-11-01T18:00:00Z" if finished else None,
        "items": items,
    }


def write_plan(path: Path, data: dict[str, object]) -> Path:
    path.write_text(json.dumps(data))
    return path


def archive(path: Path, name: str = "token.json") -> None:
    with tarfile.open(path, "w:gz") as tar:
        data = b"{}"
        info = tarfile.TarInfo(name)
        info.size = len(data)
        tar.addfile(info, io.BytesIO(data))


def resum(d: Path) -> None:
    """SHA256SUMS as backup.sh writes it, over what the directory holds now."""
    names = sorted(p.name for p in d.iterdir() if p.suffix in {".dump", ".gz", ".json"})
    sums = [f"{hashlib.sha256((d / n).read_bytes()).hexdigest()}  ./{n}" for n in names]
    (d / "SHA256SUMS").write_text("\n".join(sums) + "\n")


def backup_dir(tmp_path: Path, *, with_plan: bool = True) -> Path:
    """A directory as backup.sh writes it (with fake contents)."""
    d = tmp_path / "snap"
    d.mkdir()
    (d / "vibesoar.dump").write_bytes(b"PGDMP fake")
    for volume in (*snapshot.VOLUMES, *snapshot.CONTENT_VOLUMES):
        archive(d / f"volume-{volume}.tar.gz")
    archive(d / "flows-repo.tar.gz", "flows-repo/README.md")
    if with_plan:
        write_plan(d / "live-plan.json", plan("verified", "waiting-operator"))
    (d / "summary.txt").write_text(SUMMARY)
    (d / "env.homelab").write_text(
        "KNOTS_COMPOSE_PROJECT=knots-homelab\nKNOTS_HOSTNAME=a.home.arpa\n"
    )
    for name in snapshot.SECRET_FILES:
        (d / name).write_text("rkeller x\n")
    resum(d)
    return d


def test_a_finished_plan_passes(tmp_path: Path) -> None:
    path = write_plan(tmp_path / "p.json", plan("verified", "waiting-operator", "verified"))
    assert snapshot.plan_problems(path) == []
    assert snapshot.plan_stories(path) == 3


def test_an_unfinished_or_failed_plan_names_its_items(tmp_path: Path) -> None:
    path = write_plan(
        tmp_path / "p.json", plan("verified", "failed", "operator-turn", finished=False)
    )
    problems = snapshot.plan_problems(path)
    assert "the reset did not finish (no finishedAt)" in problems
    assert "SEC-INC-48214: failed" in problems
    assert "SEC-INC-48215: operator-turn" in problems


def test_no_plan_or_a_broken_one(tmp_path: Path) -> None:
    assert snapshot.plan_problems(tmp_path / "missing.json") == [
        "no live plan missing.json: run make homelab-reset first"
    ]
    (tmp_path / "bad.json").write_text("{")
    assert snapshot.plan_problems(tmp_path / "bad.json") == ["bad.json cannot be read"]
    write_plan(tmp_path / "empty.json", {"finishedAt": "x", "items": []})
    assert snapshot.plan_problems(tmp_path / "empty.json") == ["empty.json has no items"]


def test_a_complete_snapshot_verifies(tmp_path: Path) -> None:
    assert snapshot.verify(backup_dir(tmp_path), snapshot=True) == []


def test_a_backup_without_plan_is_no_snapshot(tmp_path: Path) -> None:
    d = backup_dir(tmp_path, with_plan=False)
    assert snapshot.verify(d, snapshot=False) == []
    assert snapshot.verify(d, snapshot=True) == ["live-plan.json is missing"]


def test_a_changed_file_fails_its_checksum(tmp_path: Path) -> None:
    d = backup_dir(tmp_path)
    (d / "vibesoar.dump").write_bytes(b"PGDMP other")
    assert snapshot.verify(d, snapshot=True) == ["vibesoar.dump: checksum does not match"]


def test_a_truncated_archive_is_found_before_a_restore(tmp_path: Path) -> None:
    d = backup_dir(tmp_path)
    volume = d / "volume-caddy-data.tar.gz"
    volume.write_bytes(volume.read_bytes()[:20])
    sums = (d / "SHA256SUMS").read_text()
    digest = hashlib.sha256(volume.read_bytes()).hexdigest()
    (d / "SHA256SUMS").write_text(
        re.sub(r"^\w+(  \./volume-caddy-data)", rf"{digest}\1", sums, flags=re.M)
    )
    assert snapshot.verify(d, snapshot=True) == [
        "volume-caddy-data.tar.gz cannot be read to its end"
    ]


ARCHIVES = [f"volume-{v}.tar.gz" for v in (*snapshot.VOLUMES, *snapshot.CONTENT_VOLUMES)]


def _verify_fails_naming(d: Path, name: str, capsys: pytest.CaptureFixture[str]) -> list[str]:
    """verify (the library and the command) refuses the directory and names ``name``."""
    problems = snapshot.verify(d, snapshot=True)
    assert problems
    assert all(name in p for p in problems), problems
    capsys.readouterr()
    assert snapshot.main(["verify", "--snapshot", str(d)]) == 1
    assert name in capsys.readouterr().err
    return problems


@pytest.mark.parametrize("name", ARCHIVES)
@pytest.mark.parametrize("cut", [1, 8, 12, 40])
@pytest.mark.parametrize("summed", [False, True], ids=["old-sums", "sums-after-damage"])
def test_a_truncated_volume_archive_fails(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], name: str, cut: int, summed: bool
) -> None:
    """Also when only the gzip trailer (CRC, length) is cut and the checksums were taken
    over the cut file: the archive is read to the end of its gzip stream."""
    d = backup_dir(tmp_path)
    path = d / name
    path.write_bytes(path.read_bytes()[:-cut])
    if summed:
        resum(d)
    problems = _verify_fails_naming(d, name, capsys)
    assert f"{name} cannot be read to its end" in problems
    assert (f"{name}: checksum does not match" in problems) is not summed


@pytest.mark.parametrize("name", ARCHIVES)
@pytest.mark.parametrize("where", ["data", "crc", "length"])
@pytest.mark.parametrize("summed", [False, True], ids=["old-sums", "sums-after-damage"])
def test_one_changed_byte_in_a_volume_archive_fails(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], name: str, where: str, summed: bool
) -> None:
    """A byte in the compressed data, or in the gzip trailer: CRC-32 and length, 4 bytes
    each."""
    d = backup_dir(tmp_path)
    path = d / name
    data = bytearray(path.read_bytes())
    at = {"data": len(data) // 2, "crc": len(data) - 6, "length": len(data) - 2}[where]
    data[at] ^= 0x01
    path.write_bytes(bytes(data))
    if summed:
        resum(d)
    problems = _verify_fails_naming(d, name, capsys)
    if summed:
        assert problems == [f"{name} cannot be read to its end"]
    else:
        assert f"{name}: checksum does not match" in problems


@pytest.mark.parametrize("name", ARCHIVES)
def test_a_missing_volume_archive_fails(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], name: str
) -> None:
    """The content volumes are optional (older backups), but not once the checksums name
    them: then the archive was lost."""
    d = backup_dir(tmp_path)
    (d / name).unlink()
    assert _verify_fails_naming(d, name, capsys) == [f"{name} is missing"]


@pytest.mark.parametrize(
    "name", ["volume-unknown.tar.gz", "notes.txt", ".hidden", "SHA256SUMS.bak", "flows-repo"]
)
def test_an_extra_file_fails(tmp_path: Path, capsys: pytest.CaptureFixture[str], name: str) -> None:
    """restore.sh would ignore a part it does not know: verify refuses it instead."""
    d = backup_dir(tmp_path)
    if name == "flows-repo":
        (d / name).mkdir()
    else:
        archive(d / name)
    assert _verify_fails_naming(d, name, capsys) == [f"{name} is not part of a backup"]
    resum(d)
    problems = snapshot.verify(d, snapshot=True)
    assert f"{name} is not part of a backup" in problems


def test_checksums_of_an_unknown_part_fail(tmp_path: Path) -> None:
    d = backup_dir(tmp_path)
    with (d / "SHA256SUMS").open("a") as sums:
        sums.write(f"{'0' * 64}  ./volume-unknown.tar.gz\n")
    assert snapshot.verify(d, snapshot=True) == [
        "SHA256SUMS names volume-unknown.tar.gz, which is not part of a backup"
    ]


def test_a_link_in_place_of_an_archive_fails(tmp_path: Path) -> None:
    d = backup_dir(tmp_path)
    name = "volume-editor-drafts.tar.gz"
    (d / name).rename(tmp_path / name)
    (d / name).symlink_to(tmp_path / name)
    assert snapshot.verify(d, snapshot=True) == [f"{name} is not part of a backup"]


def test_a_backup_from_before_the_content_volumes_verifies(tmp_path: Path) -> None:
    d = backup_dir(tmp_path)
    for volume in snapshot.CONTENT_VOLUMES:
        (d / f"volume-{volume}.tar.gz").unlink()
    resum(d)
    assert snapshot.verify(d, snapshot=True) == []


def test_missing_parts_and_summary_keys(tmp_path: Path) -> None:
    d = backup_dir(tmp_path)
    (d / "volume-dev-secrets.tar.gz").unlink()
    (d / "summary.txt").write_text("tickets 3\n")
    problems = snapshot.verify(d, snapshot=True)
    assert "volume-dev-secrets.tar.gz is missing" in problems
    assert "summary.txt has no tickets_digest" in problems
    assert "summary.txt has no audit_head" in problems


def test_a_snapshot_of_a_failed_reset_does_not_verify(tmp_path: Path) -> None:
    d = backup_dir(tmp_path)
    write_plan(d / "live-plan.json", plan("verified", "failed"))
    sums = [
        f"{hashlib.sha256(p.read_bytes()).hexdigest()}  ./{p.name}"
        for p in sorted(d.iterdir())
        if p.suffix in {".dump", ".gz", ".json"}
    ]
    (d / "SHA256SUMS").write_text("\n".join(sums) + "\n")
    assert snapshot.verify(d, snapshot=True) == ["live plan: SEC-INC-48214: failed"]


def test_install_replaces_the_old_snapshot(tmp_path: Path) -> None:
    target, new = tmp_path / "demo-ready", tmp_path / ".demo-ready.new"
    target.mkdir()
    (target / "old").write_text("1")
    new.mkdir()
    (new / "fresh").write_text("2")
    snapshot.install(new, target)
    assert sorted(p.name for p in target.iterdir()) == ["fresh"]
    assert sorted(p.name for p in tmp_path.iterdir()) == ["demo-ready"]


def test_install_without_a_new_snapshot_keeps_the_old(tmp_path: Path) -> None:
    target = tmp_path / "demo-ready"
    target.mkdir()
    (target / "old").write_text("1")
    with pytest.raises(FileNotFoundError):
        snapshot.install(tmp_path / ".demo-ready.new", target)
    assert (target / "old").is_file()


def test_install_puts_the_old_back_when_the_move_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target, new = tmp_path / "demo-ready", tmp_path / ".demo-ready.new"
    target.mkdir()
    (target / "old").write_text("1")
    new.mkdir()
    real = Path.rename

    def rename(self: Path, to: Path) -> Path:
        if self == new:
            raise OSError("disk full")
        return real(self, to)

    monkeypatch.setattr(Path, "rename", rename)
    with pytest.raises(OSError, match="disk full"):
        snapshot.install(new, target)
    assert (target / "old").is_file()
    assert new.is_dir()


def test_install_only_next_to_the_old_one(tmp_path: Path) -> None:
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    with pytest.raises(ValueError, match="next to"):
        snapshot.install(tmp_path / "a", tmp_path / "x" / "demo-ready")


def env(path: Path, project: str, host: str) -> Path:
    path.write_text(f"KNOTS_COMPOSE_PROJECT={project}\nKNOTS_HOSTNAME={host}\nOTHER=1\n")
    return path


def test_same_installation_is_project_and_host_name(tmp_path: Path) -> None:
    here = env(tmp_path / "here", "knots-homelab", "knots-test.example")
    assert snapshot.same_installation(
        env(tmp_path / "a", "knots-homelab", "knots-test.example"), here
    )
    assert not snapshot.same_installation(
        env(tmp_path / "b", "knots-homelab", "knots-prod.example"), here
    )
    assert not snapshot.same_installation(env(tmp_path / "c", "other", "knots-test.example"), here)
    (tmp_path / "d").write_text("NOTHING=1\n")
    assert not snapshot.same_installation(tmp_path / "d", tmp_path / "d")


def test_take_secret_files_keeps_the_previous_ones_privately(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    backup, secrets = tmp_path / "backup", tmp_path / "secrets"
    backup.mkdir()
    secrets.mkdir()
    (backup / "demo-users.txt").write_text("rkeller from-backup\n")
    (backup / "demo-totp.txt").write_text("rkeller SAME\n")
    (secrets / "demo-users.txt").write_text("rkeller from-target\n")
    (secrets / "demo-totp.txt").write_text("rkeller SAME\n")
    changed = snapshot.take_secret_files(backup, secrets, stamp="20261101T180000Z")
    assert changed == ["demo-users.txt"]
    assert (secrets / "demo-users.txt").read_text() == "rkeller from-backup\n"
    kept = secrets / "demo-users.txt.before-restore-20261101T180000Z"
    assert kept.read_text() == "rkeller from-target\n"
    assert stat.S_IMODE((secrets / "demo-users.txt").stat().st_mode) == 0o600
    assert not (secrets / "demo-totp.txt.before-restore-20261101T180000Z").exists()
    assert "from-" not in capsys.readouterr().out


def test_same_secrets_compares_without_printing(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    backup, secrets = tmp_path / "backup", tmp_path / "secrets"
    for d in (backup, secrets):
        d.mkdir()
        for name in snapshot.SECRET_FILES:
            (d / name).write_text("rkeller value\n")
    assert snapshot.main(["same-secrets", str(backup), str(secrets)]) == 0
    (secrets / "demo-totp.txt").write_text("rkeller other\n")
    assert snapshot.main(["same-secrets", str(backup), str(secrets)]) == 1
    out = capsys.readouterr()
    assert "value" not in out.out + out.err
    assert "other" not in out.out + out.err


def test_compare_the_backups_work_items(tmp_path: Path) -> None:
    backup = snapshot.parse_summary(SUMMARY)
    assert snapshot.compare(backup, dict(backup, tickets="320", audit_records="9100")) == []
    assert snapshot.compare(backup, dict(backup, tickets_digest="f" * 32)) == [
        "the backup's work items changed (state, priority, team or assignee)"
    ]
    assert snapshot.compare(backup, dict(backup, alembic="0043")) == [
        "another schema version than the backup's"
    ]
    assert snapshot.compare({"tickets": "1"}, backup) == [
        "the backup's summary has no tickets_digest"
    ]


def _target(name: str) -> str:
    text = MAKEFILE.read_text()
    match = re.search(rf"^{name}:.*\n((?:\t.*\n)+)", text, flags=re.M)
    assert match, name
    return match.group(1)


def test_make_targets_call_the_scripts() -> None:
    assert "scripts/homelab/snapshot.sh" in _target("homelab-snapshot")
    assert "SNAPSHOT=$(SNAPSHOT)" in _target("homelab-snapshot")
    ready = _target("homelab-demo-ready")
    assert "scripts/homelab/demo-ready.sh" in ready
    for passed in ("SNAPSHOT=$(SNAPSHOT)", "CONFIRM=$(CONFIRM)", "HOMELAB_ENV=$(HOMELAB_ENV)"):
        assert passed in ready
    restore = _target("homelab-restore")
    for passed in ("REPLANT=$(REPLANT)", "GAP=$(GAP)", "SECRETS=$(SECRETS)"):
        assert passed in restore
    text = MAKEFILE.read_text()
    start = text.index(".PHONY: homelab-init")
    phony = ""
    for line in text[start:].splitlines():
        phony += line
        if not line.endswith("\\"):
            break
    assert "homelab-snapshot" in phony
    assert "homelab-demo-ready" in phony


@pytest.mark.parametrize(
    "script", ["snapshot.sh", "demo-ready.sh", "replant.sh", "restore.sh", "backup.sh", "reset.sh"]
)
def test_scripts_are_executable_bash(script: str) -> None:
    path = HOMELAB / script
    assert path.stat().st_mode & stat.S_IXUSR
    subprocess.run(["bash", "-n", str(path)], check=True)  # noqa: S603, S607 - fixed argv


def _order(text: str, *needles: str) -> list[int]:
    found = [text.find(n) for n in needles]
    assert all(i >= 0 for i in found), [n for n, i in zip(needles, found, strict=True) if i < 0]
    return found


def test_demo_ready_restores_with_the_mock_world_then_checks() -> None:
    text = (HOMELAB / "demo-ready.sh").read_text()
    assert "REPLANT=yes GAP=skip SECRETS=keep scripts/homelab/restore.sh" in text
    positions = _order(
        text,
        "scripts/homelab/restore.sh\n",
        "scripts/homelab/status.sh ||",
        "homelab-smoke HOMELAB_ENV",
        "snapshot.py compare",
    )
    assert positions == sorted(positions)
    assert "ready:" in text
    assert "duration" in text


def test_restore_replants_before_the_apps_start() -> None:
    text = (HOMELAB / "restore.sh").read_text()
    positions = _order(
        text,
        'compose stop "${apps[@]}"',
        "pg_restore",
        "var/live-plan.json",
        "scripts/homelab/replant.sh",
        "UPDATE signal_source_cursors",
        "scripts/homelab/up.sh",
        "vs-audit verify",
        "snapshot.py compare",
    )
    assert positions == sorted(positions)


def test_restore_never_writes_the_env_file() -> None:
    """The demo users' files change only on another installation with SECRETS=backup."""
    text = (HOMELAB / "restore.sh").read_text()
    assert not re.search(r'(cp|install|mv)[^\n]*"\$ENV_FILE"\s*$', text, flags=re.M)
    take = text.index("take-secrets")
    guard = text.rindex("if ", 0, take)
    assert '"$same" = no' in text[guard:take]
    assert '"$secrets" = backup' in text[guard:take]


def test_snapshot_replaces_only_after_the_checks() -> None:
    text = (HOMELAB / "snapshot.sh").read_text()
    positions = _order(
        text,
        "status.sh",
        "snapshot.py plan",
        "vs-audit verify",
        "compose stop worker",
        "scripts/homelab/backup.sh",
        "snapshot.py verify --snapshot",
        "pg_restore --list",
        "snapshot.py install",
    )
    assert positions == sorted(positions)


def test_replant_runs_only_the_live_step_without_operators() -> None:
    text = (HOMELAB / "replant.sh").read_text()
    assert "scripts/demo_reset.sh --only live" in text
    assert "PLAY=no OPERATORS=none BACKGROUND=live" in text
    assert "reset_tunnel_down" in text


def test_backup_keeps_the_live_plan_under_its_checksums() -> None:
    text = (HOMELAB / "backup.sh").read_text()
    assert 'cp var/live-plan.json "$dir/live-plan.json"' in text
    assert "./live-plan.json) >SHA256SUMS" in text


DOCKER = r"""#!/usr/bin/env bash
set -euo pipefail
echo "$*" >>"$FAKE_CALLS"
volume() {  # the name of the -v argument
  local next=no arg
  for arg in "$@"; do
    if [ "$next" = yes ]; then echo "${arg%%:*}"; return; fi
    [ "$arg" = -v ] && next=yes
  done
}
case " $* " in
  *" volume inspect "*) [ -d "$FAKE_VOLUMES/${*: -1}" ] ;;
  *" run --rm -i "*)
    v=$FAKE_VOLUMES/$(volume "$@"); mkdir -p "$v"
    while [ "$1" != -c ]; do shift; done
    [ "${*: -1}" = /v ] || exit 64
    sh -c "$2" sh "$v" ;;
  *" run --rm "*" -czf - . "*)
    v=$FAKE_VOLUMES/$(volume "$@"); mkdir -p "$v"; tar -C "$v" -czf - . ;;
  *" exec -T postgres pg_dump "*) printf 'PGDMP fake' ;;
  *"SELECT hash FROM audit_log"*) echo ab12 ;;
  *" exec -T postgres psql "*"-tAX"*) cat >/dev/null || true; printf '%s' "$FAKE_SUMMARY" ;;
  *) cat >/dev/null 2>&1 </dev/null || true ;;
esac
"""
"""backup.sh and restore.sh run for real in a copy of scripts/homelab, against this stand-in
``docker`` on PATH: volumes are folders, the database answers the summary above. A volume's
restore runs restore.sh's own script, on the folder in place of the mount point."""

ENV = """KNOTS_PUBLIC_URL=https://knots.home.arpa
KNOTS_COMPOSE_PROJECT=knots-fake
KNOTS_HOSTNAME={host}
KNOTS_IMAGE_TAG=fake
"""


@dataclass
class Kit:
    root: Path
    volumes: Path
    calls: Path
    env: dict[str, str]

    def run(self, script: str, **extra: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(  # noqa: S603 - fixed argv
            ["bash", str(self.root / "scripts/homelab" / script)],  # noqa: S607 - bash from PATH
            capture_output=True,
            text=True,
            env={**self.env, **extra},
            check=False,
        )

    def volume(self, name: str) -> Path:
        return self.volumes / f"knots-fake_{name}"

    def log(self) -> list[str]:
        return self.calls.read_text().splitlines()


@pytest.fixture
def kit(tmp_path: Path) -> Kit:
    root = tmp_path / "root"
    homelab = root / "scripts/homelab"
    homelab.mkdir(parents=True)
    for name in ("backup.sh", "restore.sh", "lib.sh", "dbsummary.sh", "snapshot.py"):
        (homelab / name).write_bytes((HOMELAB / name).read_bytes())
        (homelab / name).chmod(0o755)
    for name in ("up.sh", "replant.sh"):
        (homelab / name).write_text(f'#!/usr/bin/env bash\necho "{name}" >>"$FAKE_CALLS"\n')
        (homelab / name).chmod(0o755)
    (root / "infra/homelab/secrets").mkdir(parents=True)
    (root / "infra/homelab/.env.homelab").write_text(ENV.format(host="a.home.arpa"))
    for name in snapshot.SECRET_FILES:
        (root / "infra/homelab/secrets" / name).write_text("rkeller x\n")
    (root / "var/flows-repo").mkdir(parents=True)
    (root / "var/flows-repo/README.md").write_text("demo content\n")
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    (bin_dir / "docker").write_text(DOCKER)
    (bin_dir / "docker").chmod(0o755)
    volumes = tmp_path / "volumes"
    for name in (*snapshot.VOLUMES, *snapshot.CONTENT_VOLUMES):
        (volumes / f"knots-fake_{name}").mkdir(parents=True)
        (volumes / f"knots-fake_{name}" / "state").write_text("at backup\n")
    calls = tmp_path / "calls.log"
    calls.touch()
    env = {
        "PATH": f"{bin_dir}:{os.environ.get('PATH', '/usr/bin:/bin')}",
        "HOME": str(tmp_path),
        "FAKE_CALLS": str(calls),
        "FAKE_VOLUMES": str(volumes),
        "FAKE_SUMMARY": SUMMARY,
    }
    return Kit(root, volumes, calls, env)


def _index(lines: list[str], needle: str) -> int:
    found = [i for i, line in enumerate(lines) if needle in line]
    assert found, needle
    return found[0]


def test_backup_saves_the_content_repository_right_after_the_dump(kit: Kit) -> None:
    done = kit.run("backup.sh", BACKUP=str(kit.root / "b"))
    assert done.returncode == 0, done.stderr
    backup = kit.root / "b"
    with tarfile.open(backup / "volume-content-repo.tar.gz") as tar:
        assert "./state" in tar.getnames()
    assert "./volume-content-repo.tar.gz" in (backup / "SHA256SUMS").read_text()
    assert snapshot.verify(backup, snapshot=False) == []
    log = kit.log()
    assert _index(log, "pg_dump") < _index(log, "knots-fake_content-repo:/v:ro")
    assert _index(log, "knots-fake_content-repo:/v:ro") < _index(log, "knots-fake_dev-secrets")


@pytest.mark.parametrize("installation", ["same", "another"])
def test_restore_brings_the_content_repository_back_on_any_installation(
    kit: Kit, installation: str
) -> None:
    """The database's versions name the volume's commits: it comes back with the database,
    while the token volumes stay on another installation (SECRETS=keep)."""
    assert kit.run("backup.sh", BACKUP=str(kit.root / "b")).returncode == 0
    for name in ("content-repo", "dev-secrets"):
        (kit.volume(name) / "state").write_text("after backup\n")
        (kit.volume(name) / "submitted-draft").write_text("x\n")
    if installation == "another":
        env_file = kit.root / "infra/homelab/.env.homelab"
        env_file.write_text(ENV.format(host="b.home.arpa"))
    kit.calls.write_text("")

    done = kit.run("restore.sh", BACKUP=str(kit.root / "b"), CONFIRM="yes")

    assert done.returncode == 0, done.stderr
    assert sorted(p.name for p in kit.volume("content-repo").iterdir()) == ["state"]
    assert (kit.volume("content-repo") / "state").read_text() == "at backup\n"
    secrets_back = (kit.volume("dev-secrets") / "state").read_text() == "at backup\n"
    assert secrets_back is (installation == "same")
    log = kit.log()
    restored = _index(log, "knots-fake_content-repo:/v ")
    assert _index(log, " stop caddy api worker") < restored < _index(log, "up.sh")


def test_a_backup_without_the_content_repository_keeps_the_volume_and_says_so(
    kit: Kit,
) -> None:
    assert kit.run("backup.sh", BACKUP=str(kit.root / "b")).returncode == 0
    backup = kit.root / "b"
    (backup / "volume-content-repo.tar.gz").unlink()
    sums = backup / "SHA256SUMS"
    sums.write_text(
        "".join(line + "\n" for line in sums.read_text().splitlines() if "content-repo" not in line)
    )
    (kit.volume("content-repo") / "state").write_text("after backup\n")

    done = kit.run("restore.sh", BACKUP=str(backup), CONFIRM="yes")

    assert done.returncode == 0, done.stderr
    assert (kit.volume("content-repo") / "state").read_text() == "after backup\n"
    assert "KNOTS_CONTENT_FETCH=reset" in done.stderr
    assert "content-repo:/v " not in kit.calls.read_text()


def _drafts(kit: Kit) -> Path:
    """A draft is a branch of the content repository plus a worktree in editor-drafts that
    the repository's worktree entries name (vibesoar_api.notebook_drafts); its saved files
    exist only in that worktree until the submit. So the volume comes back with the
    content repository, while a leaver's pending editor wipe (.leavers/<user>) is never
    undone."""
    drafts = kit.volume("editor-drafts")
    worktree = drafts / "u-rkeller/detection-2026-11-01"
    (worktree / "capabilities/detection").mkdir(parents=True)
    (worktree / ".git").write_text("gitdir: /var/lib/knots/content.git/worktrees/d\n")
    (worktree / "capabilities/detection/gold.ipynb").write_text("saved at backup\n")
    (drafts / ".leavers").mkdir()
    (drafts / ".leavers/u-leaver-before").write_text("2026-11-01T17:00:00+00:00\n")
    return worktree


def test_backup_saves_the_editor_drafts_with_the_content_repository(kit: Kit) -> None:
    _drafts(kit)
    done = kit.run("backup.sh", BACKUP=str(kit.root / "b"))
    assert done.returncode == 0, done.stderr
    backup = kit.root / "b"
    with tarfile.open(backup / "volume-editor-drafts.tar.gz") as tar:
        names = tar.getnames()
    assert "./u-rkeller/detection-2026-11-01/capabilities/detection/gold.ipynb" in names
    assert "./volume-editor-drafts.tar.gz" in (backup / "SHA256SUMS").read_text()
    assert snapshot.verify(backup, snapshot=False) == []
    log = kit.log()
    repo = _index(log, "knots-fake_content-repo:/v:ro")
    drafts = _index(log, "knots-fake_editor-drafts:/v:ro")
    assert _index(log, "pg_dump") < repo < drafts < _index(log, "knots-fake_dev-secrets")


@pytest.mark.parametrize("installation", ["same", "another"])
def test_restore_brings_the_editor_drafts_back_with_the_content_repository(
    kit: Kit, installation: str
) -> None:
    worktree = _drafts(kit)
    assert kit.run("backup.sh", BACKUP=str(kit.root / "b")).returncode == 0
    drafts = kit.volume("editor-drafts")
    (worktree / "capabilities/detection/gold.ipynb").write_text("saved after backup\n")
    (drafts / "u-rkeller/identity-2026-11-02").mkdir()
    if installation == "another":
        (kit.root / "infra/homelab/.env.homelab").write_text(ENV.format(host="b.home.arpa"))
    kit.calls.write_text("")

    done = kit.run("restore.sh", BACKUP=str(kit.root / "b"), CONFIRM="yes")

    assert done.returncode == 0, done.stderr
    assert (worktree / "capabilities/detection/gold.ipynb").read_text() == "saved at backup\n"
    assert sorted(p.name for p in (drafts / "u-rkeller").iterdir()) == ["detection-2026-11-01"]
    assert (kit.volume("content-repo") / "state").read_text() == "at backup\n"
    log = kit.log()
    restored = _index(log, "knots-fake_editor-drafts:/v ")
    assert _index(log, " stop caddy api worker") < restored < _index(log, "up.sh")


def test_a_restore_never_undoes_a_pending_editor_wipe(kit: Kit) -> None:
    """A tombstone written since the backup stays, the backup's comes back, and a link in
    place of the folder is removed itself, never followed. The editor wiped
    ``u-leaver-before``'s home since the backup."""
    _drafts(kit)
    assert kit.run("backup.sh", BACKUP=str(kit.root / "b")).returncode == 0
    drafts = kit.volume("editor-drafts")
    (drafts / ".leavers/u-leaver-before").unlink()
    (drafts / ".leavers/u-leaver-after").write_text("2026-11-01T19:00:00+00:00\n")

    done = kit.run("restore.sh", BACKUP=str(kit.root / "b"), CONFIRM="yes")

    assert done.returncode == 0, done.stderr
    assert sorted(p.name for p in (drafts / ".leavers").iterdir()) == [
        "u-leaver-after",
        "u-leaver-before",
    ]

    outside = kit.root / "outside"
    outside.mkdir()
    (outside / "keep").write_text("x\n")
    shutil.rmtree(drafts / ".leavers")
    (drafts / ".leavers").symlink_to(outside)
    done = kit.run("restore.sh", BACKUP=str(kit.root / "b"), CONFIRM="yes")
    assert done.returncode == 0, done.stderr
    assert not (drafts / ".leavers").is_symlink()
    assert sorted(p.name for p in (drafts / ".leavers").iterdir()) == ["u-leaver-before"]
    assert sorted(p.name for p in outside.iterdir()) == ["keep"]


def test_a_backup_without_the_editor_drafts_keeps_the_volume_and_says_so(kit: Kit) -> None:
    worktree = _drafts(kit)
    assert kit.run("backup.sh", BACKUP=str(kit.root / "b")).returncode == 0
    backup = kit.root / "b"
    (backup / "volume-editor-drafts.tar.gz").unlink()
    sums = backup / "SHA256SUMS"
    sums.write_text(
        "".join(
            line + "\n" for line in sums.read_text().splitlines() if "editor-drafts" not in line
        )
    )
    assert snapshot.verify(backup, snapshot=False) == []
    (worktree / "capabilities/detection/gold.ipynb").write_text("saved after backup\n")

    done = kit.run("restore.sh", BACKUP=str(backup), CONFIRM="yes")

    assert done.returncode == 0, done.stderr
    assert (worktree / "capabilities/detection/gold.ipynb").read_text() == "saved after backup\n"
    assert "no editor drafts (a backup from before NB-060c)" in done.stderr
    assert "opening it again checks it out from its branch" in done.stderr
    assert "editor-drafts:/v " not in kit.calls.read_text()
    assert (kit.volume("content-repo") / "state").read_text() == "at backup\n"
