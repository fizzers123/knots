"""The kernel spec end to end: the launcher, the real sandbox and a Jupyter client.

As the Jupyter extension does it: a TCP connection file, the kernel spec's command in the
notebook's folder, then ``execute_request`` messages. The kernel answers ``knots.fetch``
from the copied capability folder's fixtures, and the sandbox holds: no IP socket, no
``connect``, no file outside the read paths, no process, no environment.

Needs Linux with Landlock ABI 6 (as the worker's sandbox tests); skipped elsewhere.
"""

import json
import secrets
import shutil
import sys
from collections.abc import Iterator
from pathlib import Path

import pytest
from jupyter_client.blocking.client import BlockingKernelClient
from jupyter_client.connect import write_connection_file
from knots.sandbox import landlock_abi
from knots_editor import launcher

EDITOR = Path(__file__).resolve().parents[1]

REPO = EDITOR.parents[1]
DETECTION = REPO / "capabilities" / "detection"
STEM = "bronze-defender-xdr"

pytestmark = pytest.mark.skipif(
    sys.platform != "linux" or landlock_abi() < 6, reason="needs Landlock ABI 6 or later"
)


def draft(workspace: Path) -> Path:
    """A draft of the detection capability with one notebook, in its kind's folder (FT-012),
    and its fixtures."""
    folder = workspace / "detection"
    (folder / "fixtures").mkdir(parents=True)
    shutil.copy(DETECTION / "capability.yaml", folder / "capability.yaml")
    (folder / "bronze").mkdir()
    shutil.copy(DETECTION / "bronze" / f"{STEM}.ipynb", folder / "bronze" / f"{STEM}.ipynb")
    shutil.copytree(DETECTION / "fixtures" / "defender-xdr", folder / "fixtures" / "defender-xdr")
    return folder


class Kernel:
    def __init__(self, client: BlockingKernelClient) -> None:
        self.client = client

    def run(self, code: str) -> tuple[str, str, list[str]]:
        """``(status, stdout, error names)`` of one cell."""
        msg_id = self.client.execute(code, store_history=False)
        out: list[str] = []
        errors: list[str] = []
        while True:
            msg = self.client.get_iopub_msg(timeout=30)
            if msg["parent_header"].get("msg_id") != msg_id:
                continue
            kind, content = msg["msg_type"], msg["content"]
            if kind == "stream":
                out.append(str(content["text"]))
            elif kind == "error":
                errors.append(str(content["ename"]))
            elif kind == "status" and content["execution_state"] == "idle":
                break
        reply = self.client.get_shell_msg(timeout=30)
        return str(reply["content"]["status"]), "".join(out), errors


@pytest.fixture
def kernel(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Kernel]:
    import subprocess

    workspace = tmp_path / "drafts"
    folder = draft(workspace)
    connection_file, _ = write_connection_file(
        str(tmp_path / "connection.json"), key=secrets.token_hex(16).encode()
    )
    command = [
        sys.executable,
        "-I",
        "-c",
        f"import sys; sys.path.insert(0, {str(EDITOR)!r}); "
        "from knots_editor.launcher import main; import os; "
        "code = main(sys.argv[1:]); sys.stderr.flush(); os._exit(code)",
        connection_file,
    ]
    process = subprocess.Popen(  # noqa: S603 - the kernel spec's command
        command,
        cwd=folder,
        env={"PATH": "/usr/bin:/bin", launcher.WORKSPACE_ENV: str(workspace)},
        stderr=subprocess.PIPE,
    )
    client = BlockingKernelClient(connection_file=connection_file)
    client.load_connection_file()
    client.start_channels()
    try:
        client.wait_for_ready(timeout=60)
        k = Kernel(client)
        k.run(f"__vsc_ipynb_file__ = {str(folder / 'bronze' / (STEM + '.ipynb'))!r}")
        yield k
    finally:
        client.stop_channels()
        process.terminate()
        process.wait(10)


def test_fetch_replays_the_fixtures_through_the_replay_checks(kernel: Kernel) -> None:
    status, out, errors = kernel.run(
        "import knots\n"
        "tick = knots.tick()\n"
        "items = knots.fetch('alerts_v2', since=knots.cursor())\n"
        "print(tick.operation, len(items) > 0, all(len(i.sha256) == 64 for i in items))"
    )
    assert (status, errors) == ("ok", [])
    assert out.split() == ["events", "True", "True"]
    status, _, errors = kernel.run("knots.fetch('not_declared')")
    assert errors == ["NotebookRefused"]


def test_the_kernel_has_no_network(kernel: Kernel) -> None:
    status, out, errors = kernel.run(
        "import socket\n"
        "for family in (socket.AF_INET, socket.AF_INET6):\n"
        "    try:\n"
        "        socket.socket(family, socket.SOCK_STREAM)\n"
        "    except PermissionError:\n"
        "        print('refused')\n"
        "try:\n"
        "    socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n"
        "except PermissionError:\n"
        "    print('refused')\n"
        "s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n"
        "try:\n"
        "    s.connect('/run/postgresql/.s.PGSQL.5432')\n"
        "except PermissionError:\n"
        "    print('refused')\n"
    )
    assert (status, errors) == ("ok", [])
    assert out.split() == ["refused"] * 4


def test_the_kernel_is_confined(kernel: Kernel) -> None:
    status, out, errors = kernel.run(
        "import os, subprocess\n"
        "print(sorted(k for k in os.environ if k.startswith(('VIBESOAR', 'KNOTS_EDITOR'))))\n"
        "for path in ('/etc/passwd', '/proc/self/environ', os.path.expanduser('~analyst')):\n"
        "    try:\n"
        "        open(path, 'rb').close()\n"
        "        print('read', path)\n"
        "    except (PermissionError, IsADirectoryError, FileNotFoundError):\n"
        "        print('refused')\n"
        "try:\n"
        "    subprocess.run(['/bin/true'])\n"
        "except PermissionError:\n"
        "    print('refused')\n"
    )
    assert (status, errors) == ("ok", [])
    assert out.split() == ["[]", "refused", "refused", "refused", "refused"]


def test_the_draft_is_read_only_to_the_kernel(kernel: Kernel, tmp_path: Path) -> None:
    folder = tmp_path / "drafts" / "detection"
    status, out, errors = kernel.run(
        f"try:\n    open({str(folder / 'x.txt')!r}, 'w')\n"
        "except PermissionError:\n    print('refused')\n"
        f"print(open({str(folder / 'capability.yaml')!r}).read().startswith('#'))"
    )
    assert (status, errors) == ("ok", [])
    assert out.split() == ["refused", "True"]


def test_a_notebook_outside_the_capability_folder_is_refused(kernel: Kernel) -> None:
    _, _, errors = kernel.run(
        "from knots_editor import fixtures\nfixtures.use('/etc/x.ipynb')\n"
        "import knots\nknots.tick()"
    )
    assert errors == ["FlowError"]


def test_connection_file_is_kept_out_of_the_kernel(tmp_path: Path) -> None:
    """The kernel's connection file is ipc in the private directory, with the same key."""
    connection_file, _ = write_connection_file(
        str(tmp_path / "c.json"), key=secrets.token_hex(16).encode()
    )
    parsed = launcher.read_connection(Path(connection_file))
    ipc = launcher.kernel_connection(parsed, tmp_path)
    assert ipc["transport"] == "ipc"
    assert ipc["key"] == json.loads(Path(connection_file).read_text())["key"]
    assert str(ipc["ip"]).startswith(str(tmp_path))
