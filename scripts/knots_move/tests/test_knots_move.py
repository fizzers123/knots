"""OS-014: scripts/knots_move, the one-time move from the compose project vibesoar to knots.

Two kinds of test. The stand-in tests put a fake ``docker`` on PATH that keeps a small
state file and logs every call, so the refusals, the order of the steps and what the
scripts never do are checked without a daemon. The real-Docker test moves the volumes of
a scratch project with a random name into another scratch project, on the pinned
PostgreSQL image of ``infra/docker-compose.yml``; it is skipped when Docker does not answer
or that image is not here (the move never pulls it). It lists only by its scratch projects'
labels and removes both projects in a ``finally``, so it never sees another stack.
"""

from __future__ import annotations

import json
import os
import re
import secrets
import shutil
import subprocess
import sys
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import TypedDict

import pytest
import yaml

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
MOVE = ROOT / "scripts" / "knots_move" / "move.sh"
CHECK = ROOT / "scripts" / "knots_move" / "check.sh"
PROJECTS = ROOT / "scripts" / "knots_move" / "projects.sh"
COMPOSE = ROOT / "infra" / "docker-compose.yml"
PROJECT_LABEL = "com.docker.compose.project"
OLD = "scratch-old"
NEW = "scratch-new"
FILTER = re.compile(r"label=com\.docker\.compose\.project=([a-z0-9_-]+)")
OFFLINE_RUN = ["run", "--rm", "--pull", "never", "--network", "none", "--user", "0:0"]
MUTATING_OF_THE_SOURCE = ("rm", "down", "kill", "prune", "restart", "start", "up")


class Volume(TypedDict):
    project: str
    labels: dict[str, str]
    driver: str
    options: dict[str, str]


class Container(TypedDict):
    project: str
    running: bool


class State(TypedDict):
    daemon: bool
    image: bool
    copy_status: int
    volumes: dict[str, Volume]
    containers: dict[str, Container]


FAKE_DOCKER = r"""
import json
import os
import sys

state_file = os.environ["FAKE_STATE"]
with open(state_file) as handle:
    state = json.load(handle)
with open(os.environ["FAKE_CALLS"], "a") as log:
    log.write(json.dumps(sys.argv[1:]) + "\n")
args = sys.argv[1:]


def option(name):
    return args[args.index(name) + 1] if name in args else ""


def project_filter():
    value = option("--filter")
    return value.split("=", 2)[2] if value.startswith("label=com.docker.compose.project=") else None


def save():
    with open(state_file, "w") as handle:
        json.dump(state, handle)


if not state["daemon"]:
    sys.exit(1)
if args[0] == "info":
    sys.exit(0)
if args[0] == "ps":
    project = project_filter()
    for name, container in sorted(state["containers"].items()):
        if container["project"] == project and (container["running"] or "-a" in args):
            print(name)
    sys.exit(0)
if args[0] == "stop":
    for name in args[1:]:
        state["containers"][name]["running"] = False
    save()
    sys.exit(0)
if args[0] == "image":
    sys.exit(0 if state["image"] else 1)
if args[0] == "run":
    sys.exit(state["copy_status"])
if args[:2] == ["volume", "ls"]:
    project = project_filter()
    for name, volume in sorted(state["volumes"].items()):
        if volume["project"] == project:
            print(name)
    sys.exit(0)
if args[:2] == ["volume", "inspect"]:
    volume = state["volumes"].get(args[-1])
    if volume is None:
        sys.exit(1)
    template = option("--format")
    if template.startswith("{{index .Labels"):
        print(volume["labels"].get("com.docker.compose.volume", ""))
    elif template == "{{.Driver}}":
        print(volume["driver"])
    elif template.startswith("{{range $k, $v := .Labels}}"):
        print("".join(f"{k}={v}\n" for k, v in sorted(volume["labels"].items())))
    elif template.startswith("{{range $k, $v := .Options}}"):
        print("".join(f"{k}={v}\n" for k, v in sorted(volume["options"].items())))
    sys.exit(0)
if args[:2] == ["volume", "create"]:
    labels = dict(args[i + 1].split("=", 1) for i, a in enumerate(args) if a == "--label")
    state["volumes"][args[-1]] = {
        "project": labels.get("com.docker.compose.project", ""),
        "labels": labels,
        "driver": option("--driver"),
        "options": {},
    }
    save()
    sys.exit(0)
sys.exit(3)
"""
"""The stand-in docker: the few calls the scripts make, on a JSON state file."""


def old_volume(key: str) -> Volume:
    return {
        "project": OLD,
        "labels": {
            PROJECT_LABEL: OLD,
            "com.docker.compose.volume": key,
            "com.docker.compose.version": "5.7.0",
            "com.docker.compose.config-hash": "0" * 64,
        },
        "driver": "local",
        "options": {},
    }


def installed_state() -> State:
    """An install from before the rename: two volumes, the database running."""
    return {
        "daemon": True,
        "image": True,
        "copy_status": 0,
        "volumes": {
            f"{OLD}_pgdata": old_volume("pgdata"),
            f"{OLD}_dev-secrets": old_volume("dev-secrets"),
        },
        "containers": {
            f"{OLD}-postgres-1": {"project": OLD, "running": True},
            f"{OLD}-migrate-1": {"project": OLD, "running": False},
        },
    }


@dataclass
class Fake:
    root: Path

    @property
    def state_file(self) -> Path:
        return self.root / "state.json"

    @property
    def calls_file(self) -> Path:
        return self.root / "calls.jsonl"

    def write(self, state: State) -> None:
        self.state_file.write_text(json.dumps(state), encoding="utf-8")

    def state(self) -> State:
        loaded: State = json.loads(self.state_file.read_text(encoding="utf-8"))
        return loaded

    def calls(self) -> list[list[str]]:
        if not self.calls_file.exists():
            return []
        return [
            json.loads(line) for line in self.calls_file.read_text(encoding="utf-8").splitlines()
        ]

    def run(
        self, script: Path, *args: str, projects: bool = True, extra: dict[str, str] | None = None
    ) -> subprocess.CompletedProcess[str]:
        env = {k: v for k, v in os.environ.items() if not k.startswith("KNOTS_")}
        env |= {
            "PATH": f"{self.root / 'bin'}{os.pathsep}{env['PATH']}",
            "FAKE_STATE": str(self.state_file),
            "FAKE_CALLS": str(self.calls_file),
        }
        if projects:
            env |= {"KNOTS_MOVE_FROM": OLD, "KNOTS_MOVE_TO": NEW}
        env |= extra or {}
        return subprocess.run(  # noqa: S603 - the repository's own script, fixed arguments
            [str(script), *args],
            cwd=ROOT,
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )


@pytest.fixture
def fake(tmp_path: Path) -> Fake:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    docker = bin_dir / "docker"
    docker.write_text(f"#!{sys.executable} -I\n{FAKE_DOCKER}", encoding="utf-8")
    docker.chmod(0o755)
    stand_in = Fake(tmp_path)
    stand_in.write(installed_state())
    return stand_in


def commands(calls: list[list[str]]) -> list[str]:
    return [" ".join(call[:2]) if call[0] in ("volume", "image") else call[0] for call in calls]


def test_the_defaults_are_the_legacy_project_and_knots(fake: Fake) -> None:
    state = installed_state()
    state["volumes"] = {}
    state["containers"] = {}
    fake.write(state)
    assert fake.run(CHECK, projects=False).returncode == 0
    filters = {FILTER.search(" ".join(call)) for call in fake.calls()} - {None}
    assert {match.group(1) for match in filters if match} == {"vibesoar"}
    projects = PROJECTS.read_text(encoding="utf-8")
    assert "KNOTS_LEGACY_PROJECT=vibesoar\n" in projects
    assert "KNOTS_PROJECT=knots\n" in projects


def test_the_new_name_is_the_compose_project_and_the_copy_image_its_database() -> None:
    compose = yaml.safe_load(COMPOSE.read_text(encoding="utf-8"))
    assert compose["name"] == "knots"
    image = compose["services"]["postgres"]["image"]
    assert f"COPY_IMAGE={image}\n" in MOVE.read_text(encoding="utf-8")


def test_check_refuses_while_the_old_project_runs(fake: Fake) -> None:
    result = fake.run(CHECK, extra={"KNOTS_IGNORE_OLD_PROJECT": "1"})
    assert result.returncode == 1
    assert f"the old compose project {OLD} is running (1 containers)" in result.stderr
    assert "scripts/knots_move/move.sh" in result.stderr
    assert set(commands(fake.calls())) <= {"info", "ps"}


def test_check_refuses_old_volumes_without_the_new_database(fake: Fake) -> None:
    state = installed_state()
    state["containers"][f"{OLD}-postgres-1"]["running"] = False
    fake.write(state)
    refused = fake.run(CHECK)
    assert refused.returncode == 1
    assert f"{OLD} has 2 volumes and {NEW} has no database volume yet" in refused.stderr
    assert "KNOTS_IGNORE_OLD_PROJECT=1" in refused.stderr
    started_empty = fake.run(CHECK, extra={"KNOTS_IGNORE_OLD_PROJECT": "1"})
    assert started_empty.returncode == 0
    assert f"{NEW} starts on empty volumes" in started_empty.stderr
    assert set(commands(fake.calls())) <= {"info", "ps", "volume ls", "volume inspect"}


def test_check_notes_the_old_volumes_after_the_move(fake: Fake) -> None:
    state = installed_state()
    state["containers"][f"{OLD}-postgres-1"]["running"] = False
    state["volumes"][f"{NEW}_pgdata"] = {**old_volume("pgdata"), "project": NEW}
    fake.write(state)
    result = fake.run(CHECK)
    assert result.returncode == 0
    assert f"the old project {OLD} still has 2 volumes" in result.stderr


@pytest.mark.parametrize("state_change", ["nothing old", "no daemon"])
def test_check_is_silent_without_an_old_project_or_a_daemon(fake: Fake, state_change: str) -> None:
    state = installed_state()
    if state_change == "no daemon":
        state["daemon"] = False
    else:
        state["volumes"] = {}
        state["containers"] = {}
    fake.write(state)
    result = fake.run(CHECK)
    assert (result.returncode, result.stdout, result.stderr) == (0, "", "")


@pytest.mark.parametrize(
    ("names", "message"),
    [
        ({"KNOTS_MOVE_FROM": NEW}, "are the same project"),
        ({"KNOTS_MOVE_TO": "Bad Name"}, "KNOTS_MOVE_TO is not a compose project name"),
        ({"KNOTS_MOVE_FROM": "../x"}, "KNOTS_MOVE_FROM is not a compose project name"),
    ],
)
def test_bad_project_names_are_refused_before_docker(
    fake: Fake, names: dict[str, str], message: str
) -> None:
    for result in (fake.run(MOVE, "--yes", extra=names), fake.run(CHECK, extra=names)):
        assert result.returncode == 2
        assert message in result.stderr
    assert fake.calls() == []


def test_without_yes_the_plan_is_printed_and_nothing_changes(fake: Fake) -> None:
    result = fake.run(MOVE)
    assert result.returncode == 1
    assert "not a terminal; pass --yes" in result.stderr
    assert result.stdout.splitlines() == [
        f"Move the compose project {OLD} to {NEW}.",
        "Stop (kept, not removed):",
        f"  {OLD}-postgres-1",
        "Copy (the sources stay as they are):",
        f"  {OLD}_dev-secrets -> {NEW}_dev-secrets",
        f"  {OLD}_pgdata -> {NEW}_pgdata",
        "Remove: nothing.",
    ]
    assert fake.state() == installed_state()
    assert not {"stop", "volume create", "run"} & set(commands(fake.calls()))


def test_the_move_stops_then_copies_and_removes_nothing(fake: Fake) -> None:
    result = fake.run(MOVE, "--yes")
    assert result.returncode == 0, result.stderr
    calls = fake.calls()
    order = [c for c in commands(calls) if c in ("stop", "volume create", "run")]
    assert order == ["stop", "volume create", "run", "volume create", "run"]
    assert ["stop", f"{OLD}-postgres-1"] in calls
    assert not any(word in MUTATING_OF_THE_SOURCE for call in calls for word in call)
    state = fake.state()
    assert state["containers"][f"{OLD}-postgres-1"] == {"project": OLD, "running": False}
    assert f"{OLD}-migrate-1" in state["containers"]
    for key in ("pgdata", "dev-secrets"):
        assert state["volumes"][f"{OLD}_{key}"] == old_volume(key)
        assert state["volumes"][f"{NEW}_{key}"]["labels"] == {
            PROJECT_LABEL: NEW,
            "com.docker.compose.volume": key,
            "com.docker.compose.version": "5.7.0",
        }
    runs = [call for call in calls if call[0] == "run"]
    for run in runs:
        assert run[: len(OFFLINE_RUN)] == OFFLINE_RUN
        source, target = (run[i + 1] for i, a in enumerate(run) if a == "-v")
        assert source.startswith(f"{OLD}_")
        assert source.endswith(":ro")
        assert target.startswith(f"{NEW}_")
        assert not target.endswith(":ro")
    assert f"docker compose -p {OLD} down" in result.stdout
    assert f"docker volume rm {OLD}_dev-secrets {OLD}_pgdata" in result.stdout


def test_every_listing_names_one_of_the_two_projects(fake: Fake) -> None:
    fake.run(MOVE, "--yes")
    fake.run(CHECK)
    listings = [call for call in fake.calls() if call[0] == "ps" or call[:2] == ["volume", "ls"]]
    assert listings
    for call in listings:
        match = FILTER.search(" ".join(call))
        assert match is not None, call
        assert match.group(1) in (OLD, NEW)


@pytest.mark.parametrize("existing", ["a target volume", "a target container"])
def test_an_existing_target_is_refused_before_anything_stops(fake: Fake, existing: str) -> None:
    state = installed_state()
    if existing == "a target volume":
        state["volumes"][f"{NEW}_pgdata"] = {**old_volume("pgdata"), "project": NEW}
    else:
        state["containers"][f"{NEW}-postgres-1"] = {"project": NEW, "running": False}
    fake.write(state)
    result = fake.run(MOVE, "--yes")
    assert result.returncode == 1
    assert "exists already" in result.stderr or "containers already" in result.stderr
    assert fake.state() == state
    assert not {"stop", "volume create", "run"} & set(commands(fake.calls()))


def test_a_missing_copy_image_is_refused_before_anything_stops(fake: Fake) -> None:
    state = installed_state()
    state["image"] = False
    fake.write(state)
    result = fake.run(MOVE, "--yes")
    assert result.returncode == 1
    assert "is not here (never pulled)" in result.stderr
    assert fake.state() == state


def test_a_failed_copy_keeps_everything_and_says_so(fake: Fake) -> None:
    state = installed_state()
    state["copy_status"] = 1
    fake.write(state)
    result = fake.run(MOVE, "--yes")
    assert result.returncode == 1
    assert f"the copy of {OLD}_dev-secrets failed" in result.stderr
    assert f"docker volume rm {NEW}_dev-secrets" in result.stderr
    assert not any(word in MUTATING_OF_THE_SOURCE for call in fake.calls() for word in call)
    assert f"{NEW}_dev-secrets" in fake.state()["volumes"]


def docker_answers() -> bool:
    if shutil.which("docker") is None:
        return False
    info = subprocess.run(["docker", "info"], capture_output=True, timeout=30, check=False)  # noqa: S607 - docker from PATH, as the scripts call it
    return info.returncode == 0


def copy_image() -> str:
    found = re.search(r"^COPY_IMAGE=(\S+)$", MOVE.read_text(encoding="utf-8"), re.MULTILINE)
    assert found is not None
    return found.group(1)


def docker(*args: str, stdin: str | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603 - fixed arguments on scratch objects only
        ["docker", *args],  # noqa: S607 - docker from PATH, as the scripts call it
        input=stdin if stdin is not None else "",
        capture_output=True,
        text=True,
        timeout=180,
        check=False,
    )


@dataclass
class Scratch:
    old: str
    new: str
    compose_file: Path

    def compose(self, project: str, *args: str) -> subprocess.CompletedProcess[str]:
        return docker("compose", "-p", project, "-f", str(self.compose_file), *args)

    def read(self, volume: str, script: str) -> str:
        result = docker(
            *OFFLINE_RUN, "--entrypoint", "sh", "-v", f"{volume}:/v:ro", copy_image(), "-c", script
        )
        assert result.returncode == 0, result.stderr
        return result.stdout


@pytest.fixture
def scratch(tmp_path: Path) -> Iterator[Scratch]:
    if not docker_answers():
        pytest.skip("Docker does not answer")
    image = copy_image()
    if docker("image", "inspect", image).returncode != 0:
        pytest.skip(f"the move's copy image is not here and is never pulled: {image}")
    suffix = secrets.token_hex(4)
    compose_file = tmp_path / "compose.yml"
    compose_file.write_text(
        yaml.safe_dump(
            {
                "services": {
                    "holder": {
                        "image": image,
                        "pull_policy": "never",
                        "network_mode": "none",
                        "entrypoint": ["sleep", "600"],
                        "stop_grace_period": "1s",
                        "volumes": ["pgdata:/a", "dev-secrets:/b"],
                    }
                },
                "volumes": {"pgdata": None, "dev-secrets": None},
            }
        ),
        encoding="utf-8",
    )
    made = Scratch(f"os014-scratch-old-{suffix}", f"os014-scratch-new-{suffix}", compose_file)
    try:
        yield made
    finally:
        for project in (made.old, made.new):
            made.compose(project, "down", "--volumes", "--timeout", "0")
            for volume in docker(
                "volume",
                "ls",
                "--filter",
                f"label={PROJECT_LABEL}={project}",
                "--format",
                "{{.Name}}",
            ).stdout.split():
                docker("volume", "rm", volume)


TREE = (
    "cd /v && find . | sort | while read -r f; do stat -c '%n %u %g %a %F' \"$f\"; done; "
    "cat data/f link"
)
PLANT = (
    "mkdir -p /v/data && echo marker-os014 > /v/data/f && chown -R 70:70 /v/data && "
    "chmod 700 /v/data && ln -s data/f /v/link && chmod 750 /v"
)


def test_a_scratch_project_moves_with_its_data(scratch: Scratch) -> None:
    up = scratch.compose(scratch.old, "up", "-d")
    assert up.returncode == 0, up.stderr
    plant = docker(
        *OFFLINE_RUN,
        "--entrypoint",
        "sh",
        "-v",
        f"{scratch.old}_pgdata:/v",
        copy_image(),
        "-c",
        PLANT,
    )
    assert plant.returncode == 0, plant.stderr
    before = scratch.read(f"{scratch.old}_pgdata", TREE)
    names = {"KNOTS_MOVE_FROM": scratch.old, "KNOTS_MOVE_TO": scratch.new}
    env = {k: v for k, v in os.environ.items() if not k.startswith("KNOTS_")} | names

    def script(path: Path, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(  # noqa: S603 - the repository's own script, scratch projects
            [str(path), *args],
            cwd=ROOT,
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=300,
            check=False,
        )

    refused = script(CHECK)
    assert refused.returncode == 1
    assert f"the old compose project {scratch.old} is running" in refused.stderr

    moved = script(MOVE, "--yes")
    assert moved.returncode == 0, moved.stderr
    assert f"  {scratch.old}-holder-1" in moved.stdout
    old_label = f"label={PROJECT_LABEL}={scratch.old}"
    holder = docker("ps", "-a", "--filter", old_label, "--format", "{{.Names}} {{.State}}")
    assert holder.stdout.split() == [f"{scratch.old}-holder-1", "exited"]

    assert "marker-os014" in before
    assert scratch.read(f"{scratch.old}_pgdata", TREE) == before
    assert scratch.read(f"{scratch.new}_pgdata", TREE) == before

    adopted = scratch.compose(scratch.new, "up", "--no-start")
    assert adopted.returncode == 0, adopted.stderr
    for warning in ("Recreate", "doesn't match", "not created by"):
        assert warning not in adopted.stdout + adopted.stderr
    assert scratch.read(f"{scratch.new}_pgdata", TREE) == before

    noted = script(CHECK)
    assert noted.returncode == 0
    assert f"the old project {scratch.old} still has 2 volumes" in noted.stderr

    again = script(MOVE, "--yes")
    assert again.returncode == 1
    assert "containers already" in again.stderr
