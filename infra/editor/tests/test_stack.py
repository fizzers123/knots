"""The editor on a running stack and behind the real nginx (NB-073 acceptance).

Two parts, each skipped unless its environment is given (they need Docker and built
images, so they are not part of ``make test``; ``infra/editor/README.md``, "Tests"):

- ``KNOTS_EDITOR_STACK=<compose project>``: the editor container of that running stack
  (profiles full and editor) reaches nothing but the web container: no PostgreSQL, no API
  or worker (the broker), no mock world (the TEST tenant), no Keycloak, by name or by
  address; and its one kernel spec starts the sandbox, which has no network at all.
- ``KNOTS_EDITOR_GUARD_IMAGES=<web image>,<editor image>``: the web image's nginx in front
  of the editor image, with a stand-in for the API's guard route: no session is 401, a
  session that may not use the editor is 403, and neither reaches the editor; a platform
  admin gets code-server; the editor never sees the session cookie.
"""

import json
import os
import shutil
import subprocess
import time
import urllib.error
import urllib.request
from collections.abc import Iterator
from pathlib import Path

import pytest

EDITOR = Path(__file__).resolve().parents[1]
ROOT = EDITOR.parents[1]
STACK = os.environ.get("KNOTS_EDITOR_STACK", "")
GUARD_IMAGES = os.environ.get("KNOTS_EDITOR_GUARD_IMAGES", "")
DATA_SERVICES = {
    "postgres": 5432,
    "api": 8000,
    "worker": 8001,
    "mock-world": 8010,
    "keycloak": 8080,
    "scenario-db": 5432,
}
REACH = """
import json, socket, sys
out = {}
for target in json.loads(sys.argv[1]):
    host, port = target.rsplit(":", 1)
    try:
        socket.create_connection((host, int(port)), timeout=3).close()
        out[target] = "connected"
    except socket.gaierror:
        out[target] = "no_name"
    except OSError as error:
        out[target] = type(error).__name__
print(json.dumps(out))
"""


DOCKER = shutil.which("docker") or "/usr/bin/docker"
TAR = shutil.which("tar") or "/usr/bin/tar"


def docker(*args: str, stdin: bytes | None = None) -> str:
    done = subprocess.run(  # noqa: S603 - docker with fixed arguments
        [DOCKER, *args], input=stdin, capture_output=True, check=True, timeout=180
    )
    return done.stdout.decode()


def container(service: str) -> str:
    return f"{STACK}-{service}-1"


def address(service: str) -> str:
    raw = docker("inspect", "--format", "{{json .NetworkSettings.Networks}}", container(service))
    networks = json.loads(raw)
    return str(next(iter(networks.values()))["IPAddress"])


@pytest.mark.skipif(not STACK, reason="needs KNOTS_EDITOR_STACK=<running compose project>")
class TestOnTheStack:
    def test_the_editor_is_on_its_internal_network_only(self) -> None:
        raw = docker(
            "inspect", "--format", "{{json .NetworkSettings.Networks}}", container("editor")
        )
        assert list(json.loads(raw)) == [f"{STACK}_editor"]
        raw = docker("network", "inspect", "--format", "{{.Internal}}", f"{STACK}_editor")
        assert raw.strip() == "true"

    def test_the_editor_reaches_nothing_but_web(self) -> None:
        targets = [f"{name}:{port}" for name, port in DATA_SERVICES.items()]
        targets += [f"{address(name)}:{port}" for name, port in DATA_SERVICES.items()]
        targets += ["203.0.113.47:443", "web:8080"]
        raw = docker(
            "exec",
            container("editor"),
            "/opt/knots/venv/bin/python",
            "-I",
            "-c",
            REACH,
            json.dumps(targets),
        )
        found = json.loads(raw)
        the_probe_itself_works = found.pop("web:8080") == "connected"
        assert the_probe_itself_works
        assert all(v != "connected" for v in found.values()), found
        for name in DATA_SERVICES:
            assert found[f"{name}:{DATA_SERVICES[name]}"] == "no_name", name

    def test_the_kernel_has_no_network(self) -> None:
        archive = subprocess.run(  # noqa: S603 - tar of the repository's own files
            [
                TAR,
                "-C",
                str(ROOT / "capabilities"),
                "-cf",
                "-",
                "detection/capability.yaml",
                "detection/bronze/bronze-defender-xdr.ipynb",
                "detection/fixtures/defender-xdr",
            ],
            capture_output=True,
            check=True,
        ).stdout
        docker(
            "exec",
            "-i",
            container("editor"),
            "sh",
            "-c",
            "mkdir -p /home/knots/drafts/nb073-probe"
            " && tar -C /home/knots/drafts/nb073-probe -xf -",
            stdin=archive,
        )
        try:
            raw = docker(
                "exec",
                "-i",
                container("editor"),
                "/opt/knots/venv/bin/python",
                "-I",
                "-",
                "/home/knots/drafts/nb073-probe/detection",
                "bronze/bronze-defender-xdr.ipynb",
                stdin=(EDITOR / "tests" / "kernel_probe.py").read_bytes(),
            )
        finally:
            docker("exec", container("editor"), "rm", "-rf", "/home/knots/drafts/nb073-probe")
        found = json.loads(raw.strip().splitlines()[-1])
        assert found["spec"] == "KNOTS sandbox (fixtures)"
        assert found["network"] == "refused,refused,refused,refused,refused"
        operation, count, sealed = found["fetch"].split()
        assert (operation, sealed) == ("events", "True")
        assert int(count) > 0
        assert not [k for k in found["environment"].split(",") if k.startswith("VIBESOAR")]


STUB_API = """
import http.server
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        cookie = self.headers.get("Cookie") or ""
        if self.path != "/api/v1/editor/access":
            code = 404
        elif "__Host-vibesoar_session=admin1" in cookie:
            code = 204
        elif "__Host-vibesoar_session=" in cookie:
            code = 403
        else:
            code = 401
        self.send_response(code); self.send_header("Content-Length", "0"); self.end_headers()
    def log_message(self, *args): pass
http.server.ThreadingHTTPServer(("0.0.0.0", 8000), H).serve_forever()
"""
ECHO_EDITOR = """
import http.server, json
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = json.dumps({"path": self.path, "cookie": self.headers.get("Cookie")}).encode()
        self.send_response(200); self.send_header("Content-Length", str(len(body)))
        self.end_headers(); self.wfile.write(body)
    def log_message(self, *args): pass
http.server.ThreadingHTTPServer(("0.0.0.0", 8080), H).serve_forever()
"""


def _status(url: str, cookie: str | None) -> tuple[int, bytes]:
    request = urllib.request.Request(url, headers={"Cookie": cookie} if cookie else {})  # noqa: S310 - localhost
    try:
        with urllib.request.urlopen(request, timeout=10) as answer:  # noqa: S310 - localhost
            return answer.status, answer.read()
    except urllib.error.HTTPError as error:
        return error.code, b""


@pytest.fixture(scope="module")
def guarded() -> Iterator[tuple[str, str]]:
    """web (nginx) on 127.0.0.1:<port>, the stand-in API, and the editor twice: the real
    image as ``editor`` and an echo server as ``editor-echo`` (via a second nginx run)."""
    web_image, editor_image = GUARD_IMAGES.split(",")
    tag = f"nb073-guard-{os.getpid()}"
    made: list[list[str]] = []

    def run(*args: str) -> None:
        docker(*args)

    try:
        run("network", "create", f"{tag}-default")
        made.append(["network", "rm", f"{tag}-default"])
        run("network", "create", "--internal", f"{tag}-editor")
        made.append(["network", "rm", f"{tag}-editor"])
        run(
            "run",
            "-d",
            "--name",
            f"{tag}-api",
            "--network",
            f"{tag}-default",
            "--network-alias",
            "api",
            "--entrypoint",
            "/opt/knots/venv/bin/python",
            editor_image,
            "-I",
            "-c",
            STUB_API,
        )
        made.insert(0, ["rm", "-f", f"{tag}-api"])
        run(
            "run",
            "-d",
            "--name",
            f"{tag}-editor",
            "--network",
            f"{tag}-editor",
            "--network-alias",
            "editor",
            "--read-only",
            "--tmpfs=/tmp:rw,nosuid,nodev",
            "--tmpfs",
            "/home/knots:uid=10001,gid=10001",
            "--cap-drop",
            "ALL",
            editor_image,
        )
        made.insert(0, ["rm", "-f", f"{tag}-editor"])
        run(
            "run",
            "-d",
            "--name",
            f"{tag}-web",
            "--network",
            f"{tag}-default",
            "-p",
            "127.0.0.1::8080",
            web_image,
        )
        made.insert(0, ["rm", "-f", f"{tag}-web"])
        run("network", "connect", f"{tag}-editor", f"{tag}-web")
        port = docker("port", f"{tag}-web", "8080").strip().splitlines()[0].rsplit(":", 1)[1]
        base = f"http://127.0.0.1:{port}"
        for _ in range(60):
            if _status(base + "/editor/healthz", "__Host-vibesoar_session=admin1")[0] == 200:
                break
            time.sleep(1)
        yield base, tag
    finally:
        for args in made:
            subprocess.run([DOCKER, *args], capture_output=True, check=False)  # noqa: S603 - the fixture's own docker argv


@pytest.mark.skipif(not GUARD_IMAGES, reason="needs KNOTS_EDITOR_GUARD_IMAGES=<web>,<editor>")
class TestBehindTheGuard:
    def test_no_session_is_401(self, guarded: tuple[str, str]) -> None:
        assert _status(guarded[0] + "/editor/", None)[0] == 401

    def test_a_non_admin_is_403(self, guarded: tuple[str, str]) -> None:
        for path in ("/editor/", "/editor/healthz", "/editor/stable-x/static/out/x.js"):
            status, body = _status(guarded[0] + path, "__Host-vibesoar_session=analyst1")
            assert status == 403, path
            assert b"code-server" not in body

    def test_a_platform_admin_gets_the_editor(self, guarded: tuple[str, str]) -> None:
        status, body = _status(guarded[0] + "/editor/healthz", "__Host-vibesoar_session=admin1")
        assert status == 200
        assert b"status" in body
        status, body = _status(guarded[0] + "/editor/", "__Host-vibesoar_session=admin1")
        assert status == 200
        assert b"code-server" in body or b"vscode" in body.lower()

    def test_the_editor_never_sees_the_session(self, guarded: tuple[str, str]) -> None:
        base, tag = guarded
        echo = f"{tag}-echo"
        docker("rm", "-f", f"{tag}-editor")
        docker(
            "run",
            "-d",
            "--name",
            echo,
            "--network",
            f"{tag}-editor",
            "--network-alias",
            "editor",
            "--entrypoint",
            "/opt/knots/venv/bin/python",
            GUARD_IMAGES.split(",")[1],
            "-I",
            "-c",
            ECHO_EDITOR,
        )
        try:
            for _ in range(30):
                status, body = _status(base + "/editor/x?y=1", "__Host-vibesoar_session=admin1")
                if status == 200:
                    break
                time.sleep(1)
            assert json.loads(body) == {"path": "/x?y=1", "cookie": None}
        finally:
            docker("rm", "-f", echo)
