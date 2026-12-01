"""scripts/demo_reset.sh: the guards, and the live reset's steps in order (LV-020).

Fake ``docker``, ``uv``, ``make`` and ``curl`` come first on PATH and record every call
(with the worker's reset variables), so a guard that fails shows up as a call instead of
a dropped database, and the order of the steps can be read back. The plan goes to a
temporary ``DEMO_VAR_DIR``; the admin token file to a fresh directory under a temporary
``XDG_RUNTIME_DIR``, never to the repository. The fake ``docker`` answers the demo marker
query with ``FAKE_DB_STATE`` (default ``marked``) and the table count with
``FAKE_DB_TABLES`` (default ``12``). The URL guard runs for real (``DEMO_PYTHON``).
"""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[3] / "scripts" / "demo_reset.sh"
LOCAL = "postgresql://vibesoar:x@127.0.0.1:5432/vibesoar"
TOKEN = "fake-admin-token-value-0123456789"  # noqa: S105 - a fake, for the fake docker

RECORD = (
    'echo "{tool} $* [canary=${{VIBESOAR_CANARY_ENABLED:-}} '
    'lookback=${{VIBESOAR_SIGNALS_LOOKBACK_MINUTES:-}}]" >> "{calls}"\n'
)
SECRETS = json.dumps({"mock-world/admin-token": TOKEN})
HOST_QUERY_OVERRIDES_THE_URL_HOST = (
    "postgresql://vibesoar:secret-value@localhost/vibesoar?host=prod-db.bank.example"
)
"""LR-9, the review's PoC: the host query parameter overrides the URL's host."""
NO_HOST_A_SOCKET_OR_PGHOST = "postgresql://vibesoar:secret-value@/vibesoar"
DEMO_MARKER_CHECK = "exec -T postgres psql -U vibesoar -d postgres -tAX"
"""The demo marker (LR-9)."""
MARK_THE_NEW_DATABASE = "exec -T postgres psql -U vibesoar -d postgres -q"
RUNBOOK = SCRIPT.parents[1] / "docs" / "runbook.md"
RUNBOOK_HINT = (
    "docker compose -f infra/docker-compose.yml --env-file .env exec -T postgres"
    " psql -U vibesoar -d postgres -c \"COMMENT ON DATABASE vibesoar IS 'knots-demo'\""
)
"""AN-131: the one command that marks the local demo database by hand."""
CAPABILITIES_BEFORE_THE_STACK = "uv run python scripts/demo_capabilities.py"
"""NB-060: one step for capabilities/, before the stack starts; its commit and the access
rules' reach the stack's content repository (NB-076)."""
CONFIG_BEFORE_THE_STACK = "uv run python scripts/demo_config.py"
"""CF-023: before the stack starts."""
CAPABILITIES_WITH_CANARIES_ON = "uv run python scripts/demo_capabilities.py --prod"
"""NB-060: canaries on."""
CTI_SOURCE_LIFE_CYCLE_ON_THE_RUNNING_STACK = "uv run python scripts/demo_connectors.py --optional"
"""AN-090: the demo's CTI source through its life cycle."""


def _docker(calls: Path) -> str:
    """Records like the others; ``run ... cat`` prints the admin file of its volume, and
    ``psql`` answers the marker query (``-d postgres``) and the table count (``-d <db>``)."""
    return (
        "#!/bin/sh\n"
        + RECORD.format(tool="docker", calls=calls)
        + 'case "$*" in\n'
        + "  *' cat /run/vibesoar/mock-world-admin/mock-world-admin.json'*)"
        + f" echo '{SECRETS}' ;;\n"
        + "  *' psql '*'-d postgres -tAX'*) cat >/dev/null; echo \"${FAKE_DB_STATE:-marked}\" ;;\n"
        + "  *' psql '*'-tAX'*) cat >/dev/null; echo \"${FAKE_DB_TABLES:-12}\" ;;\n"
        + "  *' psql '*) cat >/dev/null ;;\n"
        + "esac\n"
        + "exit 0\n"
    )


def _run(
    tmp_path: Path,
    url: str,
    *args: str,
    succeed: bool = False,
    env: dict[str, str] | None = None,
) -> tuple[subprocess.CompletedProcess[str], list[str]]:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    calls = tmp_path / "calls"
    for tool in ("docker", "uv", "make", "curl"):
        fake = bin_dir / tool
        if not succeed:
            fake.write_text(f'#!/bin/sh\necho "{tool} $*" >> "{calls}"\nexit 99\n')
        elif tool == "docker":
            fake.write_text(_docker(calls))
        else:
            fake.write_text("#!/bin/sh\n" + RECORD.format(tool=tool, calls=calls) + "exit 0\n")
        fake.chmod(0o755)
    environment = {
        **os.environ,
        "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}",
        "DEMO_VAR_DIR": str(tmp_path / "var"),
        "DEMO_ENV_FILE": "does-not-exist.env",
        "DEMO_SETTLE_SECONDS": "0",
        "DEMO_PYTHON": sys.executable,
        "XDG_RUNTIME_DIR": str(_runtime(tmp_path)),
    }
    for name in (
        "OPERATORS",
        "OPERATOR_COMMAND",
        "BACKGROUND",
        "STACK",
        "DEMO_COMPOSE_OVERLAY",
        "PGHOSTADDR",
        "PGSERVICE",
    ):
        environment.pop(name, None)
    environment["VIBESOAR_DATABASE_URL"] = url
    environment.update(env or {})
    result = subprocess.run(  # noqa: S603 - the repository's own script, no shell
        [str(SCRIPT), *args],
        env=environment,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        check=False,
    )
    lines = calls.read_text().splitlines() if calls.exists() else []
    return result, lines


def _runtime(tmp_path: Path) -> Path:
    runtime = tmp_path / "runtime"
    runtime.mkdir(mode=0o700, exist_ok=True)
    return runtime


def _index(lines: list[str], needle: str, start: int = 0) -> int:
    for index in range(start, len(lines)):
        if needle in lines[index]:
            return index
    raise AssertionError(f"no call with {needle!r} after {start}: {lines}")


@pytest.mark.parametrize(
    "url",
    [
        "postgresql://vibesoar:secret-value@db.example:5432/vibesoar",
        "postgresql://vibesoar:secret-value@10.0.0.5:5432/vibesoar",
        HOST_QUERY_OVERRIDES_THE_URL_HOST,
        "postgresql://vibesoar:secret-value@127.0.0.1/vibesoar?hostaddr=192.0.2.10",
        "postgresql://vibesoar:secret-value@127.0.0.1/vibesoar?service=prod",
        "postgresql://vibesoar:secret-value@localhost,db.example/vibesoar",
        "postgresql+psycopg://vibesoar:secret-value@db.example/vibesoar",
        NO_HOST_A_SOCKET_OR_PGHOST,
    ],
)
def test_refuses_a_database_that_is_not_local(tmp_path: Path, url: str) -> None:
    result, calls = _run(tmp_path, url, "--yes")

    assert result.returncode == 2
    assert "only local databases are reset" in result.stderr
    assert "secret-value" not in result.stdout + result.stderr
    assert calls == []


def test_refuses_a_hostaddr_from_the_environment(tmp_path: Path) -> None:
    result, calls = _run(tmp_path, LOCAL, "--yes", env={"PGHOSTADDR": "192.0.2.10"})
    assert result.returncode == 2
    assert "PGHOSTADDR" in result.stderr
    assert calls == []


def test_refuses_an_unmarked_database_with_data(tmp_path: Path) -> None:
    """LR-9: a local database without the demo marker is neither dropped nor seeded."""
    for args in (("--yes",), ("--only", "seed")):
        result, calls = _run(
            tmp_path, LOCAL, *args, succeed=True, env={"FAKE_DB_STATE": "unmarked"}
        )
        assert result.returncode == 1, args
        assert "not marked as a KNOTS demo database" in result.stderr
        assert "COMMENT ON DATABASE vibesoar IS 'knots-demo'" in result.stderr
        assert not any("dropdb" in c or "createdb" in c or "vs-db" in c for c in calls), calls
        (tmp_path / "calls").unlink()


def test_the_hint_is_the_one_line_of_the_runbook(tmp_path: Path) -> None:
    """AN-131: one hint text. The command the refusal prints for the local stack (the
    default compose file and env file) is the runbook's, line for line, and it names the
    env file, without which compose cannot read infra/docker-compose.yml."""
    result, _ = _run(
        tmp_path,
        LOCAL,
        "--only",
        "seed",
        succeed=True,
        env={"FAKE_DB_STATE": "unmarked", "DEMO_ENV_FILE": ".env"},
    )
    assert result.returncode == 1
    lines = result.stderr.splitlines()
    hint = lines[_index(lines, "mark it once") + 1].strip()

    assert hint == RUNBOOK_HINT
    assert RUNBOOK_HINT in RUNBOOK.read_text(encoding="utf-8").splitlines()


def test_the_hint_names_the_stacks_own_compose_files(tmp_path: Path) -> None:
    """An isolated stack's hint marks that stack's database, not the developer's."""
    overlay = "e2e/stack/docker-compose.isolated.yml"
    result, _ = _run(
        tmp_path,
        LOCAL,
        "--only",
        "seed",
        succeed=True,
        env={
            "FAKE_DB_STATE": "unmarked",
            "DEMO_COMPOSE_OVERLAY": overlay,
            "DEMO_ENV_FILE": "var/isolated.env",
        },
    )
    assert result.returncode == 1
    assert (
        f"docker compose -f infra/docker-compose.yml -f {overlay} --env-file var/isolated.env"
        " exec -T postgres psql -U vibesoar -d postgres" in result.stderr
    )


def test_an_empty_or_missing_database_is_created_and_marked(tmp_path: Path) -> None:
    """The mark comes right after the create, before anything is migrated into it."""
    for state, tables in (("unmarked", "0"), ("missing", "0")):
        result, calls = _run(
            tmp_path,
            LOCAL,
            "--yes",
            "--only",
            "database",
            succeed=True,
            env={"FAKE_DB_STATE": state, "FAKE_DB_TABLES": tables},
        )
        assert result.returncode == 0, result.stderr
        position = _index(calls, "dropdb")
        right_after_the_create = _index(calls, "createdb", position) + 1
        assert "psql -U vibesoar -d postgres -q" in calls[right_after_the_create]
        _index(calls, "uv run vs-db migrate", right_after_the_create)
        (tmp_path / "calls").unlink()


def test_asks_first_and_stops_without_a_terminal(tmp_path: Path) -> None:
    result, calls = _run(tmp_path, LOCAL)

    assert result.returncode == 1
    assert "pass --yes" in result.stderr
    assert calls == []


@pytest.mark.parametrize("args", [("--force",), ("--only", "nonsense"), ("--from",)])
def test_unknown_argument_is_a_usage_error(tmp_path: Path, args: tuple[str, ...]) -> None:
    result, calls = _run(tmp_path, LOCAL, *args)

    assert result.returncode == 2
    assert "usage" in result.stderr
    assert calls == []


@pytest.mark.parametrize(
    ("name", "value"), [("OPERATORS", "maybe"), ("BACKGROUND", "loud"), ("STACK", "k8s")]
)
def test_bad_knobs_are_refused_before_anything_runs(tmp_path: Path, name: str, value: str) -> None:
    result, calls = _run(tmp_path, LOCAL, "--yes", env={name: value})

    assert result.returncode == 2
    assert name in result.stderr
    assert calls == []


def test_the_whole_reset_runs_every_step_in_order(tmp_path: Path) -> None:
    """The admin token went to a private file outside the repository for the reset only
    (deleted with its directory), and never to the output: only the fake docker holds it."""
    result, calls = _run(tmp_path, LOCAL, "--yes", succeed=True)
    assert result.returncode == 0, result.stderr

    order = [
        DEMO_MARKER_CHECK,
        "exec -T postgres dropdb -U vibesoar --if-exists --force vibesoar",
        "exec -T postgres createdb -U vibesoar vibesoar",
        MARK_THE_NEW_DATABASE,
        "uv run vs-db migrate",
        "uv run vs-db login-roles",
        "uv run vs-db seed demo",
        "uv run vs-sim dev-secrets",
        "uv run vs-inventory sync",
        "uv run vs-signals backfill --days 30",
        CAPABILITIES_BEFORE_THE_STACK,
        CONFIG_BEFORE_THE_STACK,
        "run --rm -T -e KNOTS_CONTENT_FETCH content-repo",
        "up -d --wait mock-world",
        "-T dev-secrets cat /run/vibesoar/mock-world-admin/mock-world-admin.json",
        "uv run vs-stories world --signals off",
        "up -d --wait --force-recreate worker [canary=false lookback=1440]",
        "--profile full up -d --wait [canary=false lookback=1440]",
        "uv run vs-stories live --plan",
        "up -d --wait --force-recreate worker [canary= lookback=]",
        CAPABILITIES_WITH_CANARIES_ON,
        CTI_SOURCE_LIFE_CYCLE_ON_THE_RUNNING_STACK,
        "uv run vs-audit verify",
    ]
    position = 0
    for needle in order:
        position = _index(calls, needle, position) + 1
    live = calls[_index(calls, "uv run vs-stories live")]
    assert "--operators none --background live" in live
    assert "/live-plan.json" in live
    assert list(_runtime(tmp_path).iterdir()) == []
    besides_the_fake_docker = [
        p for p in tmp_path.rglob("*") if p.is_file() and p.parent != tmp_path / "bin"
    ]
    assert not any(TOKEN in path.read_text() for path in besides_the_fake_docker)
    assert TOKEN not in result.stdout + result.stderr
    assert "Sign in again" in result.stdout


def test_one_step_on_its_own(tmp_path: Path) -> None:
    """Only the marker check on compose's PostgreSQL, then the seed (LR-9)."""
    result, calls = _run(tmp_path, LOCAL, "--only", "seed", succeed=True)
    assert result.returncode == 0, result.stderr
    steps = [c.split(" [")[0] for c in calls]
    assert [c for c in steps if " psql " not in c] == ["uv run vs-db seed demo"]
    assert "psql -U vibesoar -d postgres -tAX" in steps[0]


@pytest.mark.parametrize("name", ["flows", "connectors", "capabilities"])
def test_the_old_step_names_run_the_capabilities_step(tmp_path: Path, name: str) -> None:
    """NB-060: flows and connectors became the one step capabilities; FROM= and ONLY= keep
    accepting both names."""
    result, calls = _run(tmp_path, LOCAL, "--only", name, succeed=True)
    assert result.returncode == 0, result.stderr
    assert [c.split(" [")[0] for c in calls if c.startswith("uv ")] == [
        "uv run python scripts/demo_capabilities.py"
    ]
    assert not any("demo_flows" in c or "demo_connectors" in c for c in calls)


def test_from_a_step_needs_no_confirmation_without_the_database_step(tmp_path: Path) -> None:
    result, calls = _run(
        tmp_path,
        LOCAL,
        "--from",
        "live",
        succeed=True,
        env={"OPERATORS": "wait", "OPERATOR_COMMAND": "make demo-play ITEM={ticket}"},
    )
    assert result.returncode == 0, result.stderr
    assert not any("dropdb" in c or "vs-db" in c for c in calls)
    live = calls[_index(calls, "uv run vs-stories live")]
    assert "--operators wait" in live
    assert "--operator-command make demo-play ITEM={ticket}" in live
    _index(calls, "uv run vs-audit verify")


def test_the_host_stack_leaves_the_containers_alone(tmp_path: Path) -> None:
    result, calls = _run(
        tmp_path, LOCAL, "--yes", succeed=True, env={"STACK": "host", "BACKGROUND": "off"}
    )
    assert result.returncode == 0, result.stderr
    docker = [c for c in calls if c.startswith("docker")]
    assert docker, "PostgreSQL is still compose's"
    assert all(" postgres" in c for c in docker), docker
    assert "--background off" in calls[_index(calls, "uv run vs-stories live")]


def test_finish_runs_one_insider_retention_sweep_before_the_audit_chain() -> None:
    """AN-026 (ADR 0029 IR6): the seed's HR referral case closed no_finding 31 days before
    the demo's day is deleted right after a reset, by the worker's own task in system
    scope, not at the next 02:37; the audit chain is verified after it."""
    script = SCRIPT.read_text()
    finish = script[script.index("if run_step finish; then") :]
    finish = finish[: finish.index("\nfi\n")]
    sweep = finish.index("'insider', 'vibesoar.insider.retention'")
    assert finish.index("vibesoar.ueba.score_users") < sweep < finish.index("vs-audit verify")
    assert "procrastinate_defer_jobs_v1" in finish[sweep - 200 : sweep]
