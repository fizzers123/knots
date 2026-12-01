"""AN-131: the local compose's init on a fresh clone and a fresh volume.

The one-shot ``content-repo`` (``infra/content-repo/content-repo.sh``) runs here against
temporary directories, as uid 10001 does in its container. The PostgreSQL init folder
(``infra/postgres/initdb/``) marks the one database the image initialises, and the demo
reset's own marker check (``scripts/demo_reset.sh``, through a fake ``docker`` that runs its
``psql`` calls on the test server) accepts that database and refuses one created later.
"""

import os
import re
import secrets
import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path

import psycopg
import pytest
import yaml
from psycopg import sql
from sqlalchemy.engine import make_url

from vibesoar_db.settings import DbSettings

ROOT = Path(__file__).resolve().parents[3]
COMPOSE = ROOT / "infra" / "docker-compose.yml"
CONTENT_REPO_SCRIPT = ROOT / "infra" / "content-repo" / "content-repo.sh"
INITDB = ROOT / "infra" / "postgres" / "initdb"
MARKER_SQL = INITDB / "10-knots-demo-marker.sql"
DEMO_RESET = ROOT / "scripts" / "demo_reset.sh"
DEMO_MARKER = "knots-demo"
MAIN = "refs/heads/main"
EMPTY_NOTICE = "content-repo: no demo content repository"
PSQL_EXECUTE = "\\gexec"


def _services() -> dict[str, dict[str, object]]:
    loaded = yaml.safe_load(COMPOSE.read_text(encoding="utf-8"))
    assert isinstance(loaded, dict)
    services = loaded["services"]
    assert isinstance(services, dict)
    return services


def _git(*args: str, cwd: Path | None = None) -> str:
    done = subprocess.run(  # noqa: S603 - git with fixed arguments, no shell
        ["git", *args],  # noqa: S607 - git from PATH, as in the image
        cwd=cwd,
        env=_git_env(cwd or Path.cwd()),
        capture_output=True,
        text=True,
        check=True,
    )
    return done.stdout.strip()


def _git_env(home: Path) -> dict[str, str]:
    return {
        "PATH": os.environ["PATH"],
        "HOME": str(home),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_AUTHOR_NAME": "admin1",
        "GIT_AUTHOR_EMAIL": "admin1@bank.example",
        "GIT_COMMITTER_NAME": "admin1",
        "GIT_COMMITTER_EMAIL": "admin1@bank.example",
    }


def _demo_content(source: Path, text: str) -> str:
    """A demo content repository as the demo scripts make it: a working copy on main."""
    if not (source / ".git").exists():
        source.mkdir(parents=True, exist_ok=True)
        _git("-c", "init.defaultBranch=main", "init", "-q", cwd=source)
    (source / "README.md").write_text(text, encoding="utf-8")
    _git("add", "README.md", cwd=source)
    _git("commit", "-q", "-m", text, cwd=source)
    return _git("rev-parse", "HEAD", cwd=source)


def _content_repo(
    tmp_path: Path, source: Path, fetch: str | None = None
) -> subprocess.CompletedProcess[str]:
    repository = tmp_path / "content.git"
    repository.mkdir(exist_ok=True)
    environment = {
        **_git_env(tmp_path),
        "KNOTS_CONTENT_SOURCE": str(source),
        "KNOTS_CONTENT_REPOSITORY": str(repository),
        "KNOTS_CONTENT_HOME": str(tmp_path / "home"),
    }
    if fetch is not None:
        environment["KNOTS_CONTENT_FETCH"] = fetch
    return subprocess.run(  # noqa: S603 - the repository's own script, no shell
        ["sh", str(CONTENT_REPO_SCRIPT)],  # noqa: S607 - sh as the compose entrypoint runs it
        env=environment,
        capture_output=True,
        text=True,
        check=False,
    )


def _main_of(repository: Path) -> str | None:
    done = subprocess.run(  # noqa: S603 - git with fixed arguments, no shell
        ["git", "-C", str(repository), "rev-parse", "--verify", "--quiet", MAIN],  # noqa: S607 - git from PATH
        env=_git_env(repository),
        capture_output=True,
        text=True,
        check=False,
    )
    return done.stdout.strip() if done.returncode == 0 else None


def test_the_compose_service_runs_the_script_from_the_infra_folder() -> None:
    service = _services()["content-repo"]
    assert service["entrypoint"] == ["sh", "/opt/knots-content-repo/content-repo.sh"]
    assert "command" not in service
    assert service["volumes"] == [
        "./content-repo:/opt/knots-content-repo:ro",
        "..:/flows-repo:ro",
        "content-repo:/var/lib/knots/content.git",
    ]
    assert service["user"] == "10001:10001"
    assert "environment" not in service


@pytest.mark.parametrize("prepare", ["missing", "empty folder"])
def test_a_fresh_clone_gets_an_empty_content_repository_on_main(
    tmp_path: Path, prepare: str
) -> None:
    """The fresh laptop's `make docker-up`: no var/flows-repo (or the homelab's empty
    folder). The source tree around it is a git repository, which is never cloned."""
    tree = tmp_path / "tree"
    _demo_content(tree, "the source tree, never the content")
    source = tree / "var" / "flows-repo"
    if prepare == "empty folder":
        source.mkdir(parents=True)

    done = _content_repo(tmp_path, source)

    assert done.returncode == 0, done.stderr
    repository = tmp_path / "content.git"
    assert _git("symbolic-ref", "HEAD", cwd=repository) == MAIN
    assert _git("rev-parse", "--is-bare-repository", cwd=repository) == "true"
    assert _main_of(repository) is None
    assert EMPTY_NOTICE in done.stderr
    assert "make demo-reset CONFIRM=yes" in done.stderr


def test_the_reset_fills_the_empty_repository_on_the_same_volume(tmp_path: Path) -> None:
    """docker-up first (empty), then the reset's commit and its fetch "reset", then the
    access rules' commit and "fast-forward"; a later `up` keeps main where it is."""
    source = tmp_path / "flows-repo"
    assert _content_repo(tmp_path, source).returncode == 0
    repository = tmp_path / "content.git"

    first = _demo_content(source, "capabilities by admin1")
    reset = _content_repo(tmp_path, source, "reset")
    assert reset.returncode == 0, reset.stderr
    assert _main_of(repository) == first

    second = _demo_content(source, "access rules by admin1")
    forward = _content_repo(tmp_path, source, "fast-forward")
    assert forward.returncode == 0, forward.stderr
    assert _main_of(repository) == second

    _demo_content(source, "a later demo commit")
    again = _content_repo(tmp_path, source)
    assert again.returncode == 0, again.stderr
    assert _main_of(repository) == second
    assert EMPTY_NOTICE not in again.stderr


def test_an_existing_demo_content_repository_is_cloned(tmp_path: Path) -> None:
    source = tmp_path / "flows-repo"
    head = _demo_content(source, "capabilities by admin1")

    done = _content_repo(tmp_path, source)

    assert done.returncode == 0, done.stderr
    assert _main_of(tmp_path / "content.git") == head
    assert EMPTY_NOTICE not in done.stderr


@pytest.mark.parametrize("mode", ["reset", "fast-forward"])
def test_a_fetch_without_the_demo_content_repository_fails_loudly(
    tmp_path: Path, mode: str
) -> None:
    done = _content_repo(tmp_path, tmp_path / "flows-repo", mode)

    assert done.returncode == 128, done.stderr
    assert _main_of(tmp_path / "content.git") is None


def test_an_unknown_fetch_mode_changes_nothing(tmp_path: Path) -> None:
    source = tmp_path / "flows-repo"
    _demo_content(source, "capabilities by admin1")

    done = _content_repo(tmp_path, source, "pull")

    assert done.returncode == 2
    assert "KNOTS_CONTENT_FETCH is reset or fast-forward" in done.stderr
    assert list((tmp_path / "content.git").iterdir()) == []


def test_postgres_runs_the_init_folder_read_only() -> None:
    service = _services()["postgres"]
    volumes = service["volumes"]
    assert isinstance(volumes, list)
    assert "./postgres/initdb:/docker-entrypoint-initdb.d:ro" in volumes
    assert sorted(path.name for path in INITDB.iterdir()) == [MARKER_SQL.name]


def test_the_init_marker_is_the_resets_marker() -> None:
    assert f"demo_marker={DEMO_MARKER}\n" in DEMO_RESET.read_text(encoding="utf-8")
    assert f"'{DEMO_MARKER}'" in MARKER_SQL.read_text(encoding="utf-8")


def _marker_statement() -> str:
    """The init file's query; psql's ``\\gexec`` runs each value it returns."""
    text = MARKER_SQL.read_text(encoding="utf-8").strip()
    assert text.endswith(PSQL_EXECUTE)
    return text.removesuffix(PSQL_EXECUTE).strip()


def _server_url() -> str:
    return os.environ.get("VIBESOAR_TEST_DATABASE_URL") or (
        DbSettings().database_url.get_secret_value()
    )


def _url_of(server: str, name: str) -> str:
    return make_url(server).set(database=name).render_as_string(hide_password=False)


def _initialise_like_the_image(url: str) -> None:
    """What the image's entrypoint does with the init file on POSTGRES_DB (psql -f)."""
    with psycopg.connect(url, autocommit=True) as conn:
        rows = conn.execute(_marker_statement()).fetchall()
        assert len(rows) == 1
        statement = rows[0][0]
        assert isinstance(statement, str)
        conn.execute(statement.encode())


def _comment_of(admin: psycopg.Connection[tuple[object, ...]], name: str) -> object:
    row = admin.execute(
        "SELECT shobj_description(oid, 'pg_database') FROM pg_database WHERE datname = %s",
        (name,),
    ).fetchone()
    assert row is not None
    return row[0]


FAKE_DOCKER = """#!{python}
import os, re, sys
import psycopg
from psycopg import sql
from sqlalchemy.engine import make_url

args = sys.argv[1:]
with open(os.environ["FAKE_CALLS"], "a", encoding="utf-8") as calls:
    calls.write("docker " + " ".join(args) + "\\n")
if "psql" not in args:
    sys.exit(0)
psql = args[args.index("psql") + 1:]
database = psql[psql.index("-d") + 1]
variables = dict(psql[i + 1].split("=", 1) for i, a in enumerate(psql) if a == "-v")
url = make_url(os.environ["FAKE_SERVER_URL"]).set(database=database)
with psycopg.connect(url.render_as_string(hide_password=False), autocommit=True) as conn:
    def quoted(match):
        name = variables[match.group(2)]
        value = sql.Literal(name) if match.group(1) == "'" else sql.Identifier(name)
        return value.as_string(conn)
    text = re.sub(r":(['\\"])(\\w+)\\1", quoted, sys.stdin.read())
    for row in conn.execute(text.encode()).fetchall():
        print(row[0])
"""
"""A ``docker`` whose ``exec -T postgres psql ...`` runs the reset's SQL (with its ``-v``
values quoted as psql does) on the test server; any other call is recorded only."""


@pytest.fixture
def server() -> str:
    url = _server_url()
    try:
        with psycopg.connect(url, connect_timeout=3):
            pass
    except psycopg.OperationalError as error:
        if os.environ.get("VIBESOAR_REQUIRE_DB") == "1":
            raise
        pytest.skip(f"PostgreSQL not reachable ({error.__class__.__name__}); run `make db-up`")
    return url


@pytest.fixture
def databases(server: str) -> Iterator[list[str]]:
    created: list[str] = []
    yield created
    with psycopg.connect(server, autocommit=True) as admin:
        for name in created:
            admin.execute(
                sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(name))
            )


def _create(server: str, databases: list[str], role: str) -> str:
    name = f"vibesoar_test_an131_{role}_{secrets.token_hex(4)}"
    databases.append(name)
    with psycopg.connect(server, autocommit=True) as admin:
        admin.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(name)))
    with psycopg.connect(_url_of(server, name), autocommit=True) as conn:
        conn.execute("CREATE TABLE migrated (id integer)")
    return name


def _seed_with_the_reset(tmp_path: Path, server: str, name: str) -> tuple[int, str, list[str]]:
    """``scripts/demo_reset.sh --only seed``: the marker check, then ``vs-db seed demo``."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    calls = tmp_path / "calls"
    calls.unlink(missing_ok=True)
    docker = bin_dir / "docker"
    docker.write_text(FAKE_DOCKER.format(python=sys.executable), encoding="utf-8")
    uv = bin_dir / "uv"
    uv.write_text(f'#!/bin/sh\necho "uv $*" >> "{calls}"\nexit 0\n', encoding="utf-8")
    for tool in (docker, uv):
        tool.chmod(0o755)
    user = make_url(server).username or ""
    local = make_url(server).set(host="127.0.0.1", database=name, username=user)
    environment = {
        **os.environ,
        "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}",
        "DEMO_ENV_FILE": "does-not-exist.env",
        "DEMO_PYTHON": sys.executable,
        "DEMO_VAR_DIR": str(tmp_path / "var"),
        "FAKE_CALLS": str(calls),
        "FAKE_SERVER_URL": server,
        "VIBESOAR_DATABASE_URL": local.render_as_string(hide_password=False),
    }
    for variable in ("DEMO_COMPOSE_OVERLAY", "PGHOSTADDR", "PGSERVICE", "STACK"):
        environment.pop(variable, None)
    done = subprocess.run(  # noqa: S603 - the repository's own script, no shell
        [str(DEMO_RESET), "--only", "seed"],
        env=environment,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        check=False,
    )
    lines = calls.read_text(encoding="utf-8").splitlines() if calls.exists() else []
    return done.returncode, done.stderr, lines


def test_the_init_marks_only_the_database_the_image_creates(
    tmp_path: Path, server: str, databases: list[str]
) -> None:
    """LR-9 stays: the database initialised with the volume is marked and the reset takes
    it; a database created later on the same server (as `createdb` would) is not, and the
    reset refuses it without seeding."""
    initialised = _create(server, databases, "initdb")
    _initialise_like_the_image(_url_of(server, initialised))
    later = _create(server, databases, "later")

    with psycopg.connect(server, autocommit=True) as admin:
        assert _comment_of(admin, initialised) == DEMO_MARKER
        assert _comment_of(admin, later) is None

    code, stderr, calls = _seed_with_the_reset(tmp_path, server, initialised)
    assert code == 0, stderr
    assert "uv run vs-db seed demo" in calls

    code, stderr, calls = _seed_with_the_reset(tmp_path, server, later)
    assert code == 1
    assert "not marked as a KNOTS demo database" in stderr
    assert not any(line.startswith("uv ") for line in calls), calls
    assert re.search(rf"COMMENT ON DATABASE {later} IS '{DEMO_MARKER}'", stderr)
