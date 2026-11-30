"""The scenario child under Landlock (LR-6 follow-up): it cannot read the mock world's
admin token file, another process's environment or the repository's working tree, and
reaches only the scratch database's and the mock world's TCP ports."""

import json
import os
import socket
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest
from knots.sandbox import landlock_abi

from vibesoar_worker.flows.confine import MIN_CHILD_ABI, child_policy, confine_child, git_dirs

pytestmark = pytest.mark.skipif(
    sys.platform != "linux" or landlock_abi() < MIN_CHILD_ABI,
    reason="needs Landlock ABI 4 (TCP rules)",
)

PROBE = textwrap.dedent(
    """
    import json, os, socket, sys
    from pathlib import Path
    from vibesoar_worker.flows.confine import child_policy, confine_child

    args = json.loads(sys.argv[1])
    env = {
        "VIBESOAR_DEMO_CONNECTORS": "http",
        "VIBESOAR_MOCK_WORLD_URL": f"http://127.0.0.1:{args['world']}",
        "VIBESOAR_DEV_SECRETS_FILE": args["dev_secrets"],
    }
    policy = child_policy(
        database_url=f"postgresql://run@127.0.0.1:{args['db']}/scratch",
        repository=Path(args["repository"]),
        private=Path(args["private"]),
        env=env,
    )
    assert confine_child(policy) is None
    found = {}

    def attempt(name, action):
        try:
            action()
            found[name] = "ok"
        except OSError as error:
            found[name] = type(error).__name__

    attempt("admin_token", lambda: Path(args["admin"]).read_text())
    attempt("dev_secrets", lambda: Path(args["dev_secrets"]).read_text())
    attempt("parent_environ", lambda: Path(f"/proc/{os.getppid()}/environ").read_bytes())
    attempt("working_tree", lambda: Path(args["repository"], "secrets", "x.json").read_text())
    attempt("git_dir", lambda: Path(args["repository"], ".git", "HEAD").read_text())
    attempt("private_write", lambda: Path(args["private"], "f").write_text("x"))
    attempt("tmp_write", lambda: Path("/tmp", "knots-escape-probe").write_text("x"))
    attempt("import", lambda: __import__("xml.dom.minidom"))

    def connect(port):
        with socket.create_connection(("127.0.0.1", port), timeout=2):
            pass

    attempt("db_port", lambda: connect(args["db"]))
    attempt("world_port", lambda: connect(args["world"]))
    attempt("other_port", lambda: connect(args["other"]))
    print(json.dumps(found))
    """
)


def listener() -> socket.socket:
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind(("127.0.0.1", 0))
    server.listen(4)
    return server


def test_the_child_reads_and_reaches_only_what_its_run_needs(tmp_path: Path) -> None:
    repository = tmp_path / "repo"
    (repository / ".git").mkdir(parents=True)
    (repository / ".git" / "HEAD").write_text("ref: refs/heads/main\n")
    (repository / "secrets").mkdir()
    (repository / "secrets" / "x.json").write_text("{}")
    admin = tmp_path / "mock-world-admin" / "secrets.json"
    admin.parent.mkdir()
    admin.write_text('{"mock-world/admin-token": "not-a-real-token"}')
    dev_secrets = tmp_path / "dev-secrets" / "dev-secrets.json"
    dev_secrets.parent.mkdir()
    dev_secrets.write_text("{}")
    private = tmp_path / "private"
    private.mkdir(mode=0o700)
    servers = [listener() for _ in range(3)]
    db, world, other = (s.getsockname()[1] for s in servers)
    try:
        args = {
            "repository": str(repository),
            "admin": str(admin),
            "dev_secrets": str(dev_secrets),
            "private": str(private),
            "db": db,
            "world": world,
            "other": other,
        }
        done = subprocess.run(  # noqa: S603 - fixed argv
            [sys.executable, "-I", "-c", PROBE, json.dumps(args)],
            capture_output=True,
            cwd=private,
            env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(private)},
            timeout=60,
            check=False,
        )
    finally:
        for server in servers:
            server.close()
    assert done.returncode == 0, done.stderr.decode()[-2000:]
    found = json.loads(done.stdout.decode().strip().splitlines()[-1])
    assert found == {
        "admin_token": "PermissionError",
        "dev_secrets": "ok",
        "parent_environ": "PermissionError",
        "working_tree": "PermissionError",
        "git_dir": "ok",
        "private_write": "ok",
        "tmp_write": "PermissionError",
        "import": "ok",
        "db_port": "ok",
        "world_port": "ok",
        "other_port": "PermissionError",
    }


def test_http_mode_fails_closed_without_landlock(tmp_path: Path) -> None:
    """The in-process world needs no world and no token file, and holds nothing secret, so
    it runs unconfined."""
    http = child_policy(
        database_url="postgresql://run@scenario-db:5432/scratch",
        repository=tmp_path,
        private=tmp_path,
        env={"VIBESOAR_DEMO_CONNECTORS": "http", "VIBESOAR_MOCK_WORLD_URL": "http://w:8010"},
    )
    assert (http.http, http.ports) == (True, (5432, 8010))
    assert confine_child(http, abi=3) == "SandboxUnavailable: landlock"
    assert confine_child(http, abi=0) == "SandboxUnavailable: landlock"
    in_process = child_policy(
        database_url="postgresql://run@db:55432/scratch",
        repository=tmp_path,
        private=tmp_path,
        env={"VIBESOAR_DEV_SECRETS_FILE": str(tmp_path / "x.json")},
    )
    assert (in_process.http, in_process.ports) == (False, (55432,))
    assert str(tmp_path / "x.json") not in in_process.read
    assert confine_child(in_process, abi=0) is None


def test_only_the_git_directory_of_the_repository_is_granted(tmp_path: Path) -> None:
    (tmp_path / "plain" / ".git").mkdir(parents=True)
    assert git_dirs(tmp_path / "plain") == [str(tmp_path / "plain" / ".git")]
    linked = tmp_path / "linked"
    linked.mkdir()
    gitdir = tmp_path / "main" / ".git" / "worktrees" / "linked"
    gitdir.mkdir(parents=True)
    (gitdir / "commondir").write_text("../..\n")
    (linked / ".git").write_text(f"gitdir: {gitdir}\n")
    assert git_dirs(linked) == [str(gitdir), str((gitdir / "../..").resolve())]
    bare = tmp_path / "bare.git"
    bare.mkdir()
    assert git_dirs(bare) == [str(bare)]
