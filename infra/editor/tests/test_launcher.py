"""The launcher starts the kernel exactly as the worker does, and fails closed."""

import json
import socket
import stat
import threading
from pathlib import Path

import pytest
from knots.protocol import Mode
from knots.sandbox import Config, default_read_paths
from knots_editor import launcher

from vibesoar_worker.flows import sandbox as worker

EDITOR = Path(__file__).resolve().parents[1]

KEY = "0123456789abcdef0123456789abcdef"


def connection(tmp_path: Path, **changes: object) -> Path:
    raw: dict[str, object] = {
        "transport": "tcp",
        "ip": "127.0.0.1",
        "shell_port": 40001,
        "iopub_port": 40002,
        "stdin_port": 40003,
        "control_port": 40004,
        "hb_port": 40005,
        "key": KEY,
        "signature_scheme": "hmac-sha256",
        "kernel_name": "knots-sandbox",
    }
    raw.update(changes)
    path = tmp_path / "connection.json"
    path.write_text(json.dumps(raw))
    return path


def test_the_environment_is_the_workers(tmp_path: Path) -> None:
    channel = tmp_path / "channel.sock"
    assert launcher.environment(tmp_path, channel, "t") == worker.environment(
        tmp_path, channel, "t"
    )


def test_the_command_is_the_workers(tmp_path: Path) -> None:
    config = tmp_path / "sandbox.json"
    assert launcher.sandbox_command(config) == worker.sandbox_command(Mode.RUN, config)
    assert launcher.sandbox_command(config)[1:4] == ["-I", "-m", "knots.sandbox"]


def test_the_limits_are_the_workers_but_cpu(tmp_path: Path) -> None:
    defaults = worker.SandboxSettings().limits(1)
    limits = launcher.sandbox_config(tmp_path, None).limits
    assert (limits.memory_bytes, limits.file_bytes, limits.open_files) == (
        defaults.memory_bytes,
        defaults.file_bytes,
        defaults.open_files,
    )
    assert limits.cpu_seconds == launcher.CPU_SECONDS


def test_the_config_reads_only_the_runtime_and_the_capability_folder(tmp_path: Path) -> None:
    folder = tmp_path / "drafts" / "detection"
    config = Config.from_json(launcher.sandbox_config(tmp_path, folder).to_json())
    assert config.mode is Mode.RUN
    assert config.workdir == str(tmp_path)
    assert config.connection_file == str(tmp_path / "kernel.json")
    extra = [p for p in config.read_paths if p not in default_read_paths()]
    assert str(folder) in extra
    assert str(tmp_path / "drafts") not in config.read_paths
    for path in extra:
        assert path in (str(folder), str(launcher.package_root())) or "contracts" in path


def test_the_files_are_private(tmp_path: Path) -> None:
    parsed = launcher.read_connection(connection(tmp_path))
    work = tmp_path / "work"
    work.mkdir(mode=0o700)
    config = launcher.prepare(work, parsed, None)
    for path in (
        config,
        work / "kernel.json",
        work / "ipython/profile_default/ipython_kernel_config.py",
    ):
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
    kernel = json.loads((work / "kernel.json").read_text())
    assert kernel["transport"] == "ipc"
    assert kernel["key"] == KEY
    profile = (work / "ipython/profile_default/ipython_kernel_config.py").read_text()
    assert "HistoryManager.enabled = False" in profile
    assert "fixtures.install(None)" in profile


@pytest.mark.parametrize(
    "changes",
    [
        {"transport": "ipc"},
        {"ip": "0.0.0.0"},  # noqa: S104 - the value under test
        {"ip": "192.0.2.10"},
        {"key": ""},
        {"signature_scheme": "hmac-md5"},
        {"shell_port": 22},
        {"shell_port": "40001"},
        {"hb_port": 40001},
    ],
)
def test_a_connection_file_outside_the_rules_is_refused(
    tmp_path: Path, changes: dict[str, object]
) -> None:
    with pytest.raises(launcher.LaunchError):
        launcher.read_connection(connection(tmp_path, **changes))


def test_an_unreadable_connection_file_is_refused(tmp_path: Path) -> None:
    (tmp_path / "connection.json").write_text("{")
    with pytest.raises(launcher.LaunchError, match="connection_file"):
        launcher.read_connection(tmp_path / "connection.json")


def test_the_capability_folder_is_found_inside_the_workspace_only(tmp_path: Path) -> None:
    workspace = tmp_path / "drafts"
    folder = workspace / "draft-1" / "detection"
    (folder / "tests").mkdir(parents=True)
    (folder / "capability.yaml").write_text("capability: detection\n")
    assert launcher.capability_folder(folder / "tests", workspace) == folder
    assert launcher.capability_folder(folder, workspace) == folder
    assert launcher.capability_folder(workspace, workspace) is None
    assert launcher.capability_folder(tmp_path, workspace) is None
    (tmp_path / "capability.yaml").write_text("x")
    assert launcher.capability_folder(workspace / "draft-1", workspace) is None


def _peer(listener_path: Path, message: bytes) -> None:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.connect(str(listener_path))
        sock.sendall(message)
        sock.recv(1)


@pytest.mark.parametrize(
    ("message", "step"),
    [
        (b'{"op":"sandbox","status":"failed","step":"landlock"}\n', "sandbox_landlock"),
        (b'{"op":"hello"}\n', "sandbox_protocol"),
        (b"not json\n", "sandbox_protocol"),
    ],
)
def test_no_ready_no_kernel(tmp_path: Path, message: bytes, step: str) -> None:
    path = tmp_path / "c.sock"
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
        listener.bind(str(path))
        listener.listen(1)
        threading.Thread(target=_peer, args=(path, message), daemon=True).start()
        with pytest.raises(launcher.LaunchError) as raised:
            launcher.wait_ready(listener, 5)
    assert raised.value.step == step


def test_a_silent_sandbox_times_out(tmp_path: Path) -> None:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
        listener.bind(str(tmp_path / "c.sock"))
        listener.listen(1)
        with pytest.raises(launcher.LaunchError, match="sandbox_timeout"):
            launcher.wait_ready(listener, 0.2)


def test_the_kernel_spec_starts_the_launcher() -> None:
    spec = json.loads((EDITOR / "kernel" / "kernel.json").read_text())
    assert spec["display_name"] == "KNOTS sandbox (fixtures)"
    assert spec["argv"][1:] == ["-I", "-m", "knots_editor.launcher", "{connection_file}"]
    assert spec["env"] == {}
    assert spec["interrupt_mode"] == "message"
    assert spec["language"] == "python"


def test_usage(capsys: pytest.CaptureFixture[str]) -> None:
    assert launcher.main([]) == 64
    assert "usage" in capsys.readouterr().err
