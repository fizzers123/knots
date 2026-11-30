"""The person router (``people.py``): one editor per person with that person's own home,
the session secret as the only cookie code-server sees, the person header never passed
on, nothing from inside the container, websockets through, and the leaver wipe."""

import asyncio
import json
import sys
from collections.abc import AsyncIterator, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final

import pytest
from knots_claude import people

FAKE: Final = Path(__file__).resolve().parent / "fake_code_server.py"


def _fake(person: str, layout: people.Layout) -> Sequence[str]:
    return [sys.executable, "-I", str(FAKE), str(layout.socket(person))]


@dataclass
class Served:
    router: people.Router
    port: int
    layout: people.Layout


@pytest.fixture
async def served(tmp_path: Path) -> AsyncIterator[Served]:
    layout = people.Layout(
        homes=tmp_path / "people", drafts=tmp_path / "drafts", run=tmp_path / "run"
    )
    layout.drafts.mkdir()
    router = people.Router(layout=layout, command=_fake, outside=lambda _: True)
    server = await asyncio.start_server(router.handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    async with server:
        yield Served(router, port, layout)
        for person in list(router.editors):
            await router.stop(person)


async def _request(port: int, raw: bytes) -> tuple[int, bytes]:
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    writer.write(raw)
    await writer.drain()
    data = await asyncio.wait_for(reader.read(), 30)
    writer.close()
    status = int(data.split(b" ", 2)[1])
    return status, data.split(b"\r\n\r\n", 1)[1]


def _get(person: str | None, extra: str = "") -> bytes:
    named = f"X-Knots-Editor-Person: {person}\r\n" if person is not None else ""
    return (
        f"GET /stable/x HTTP/1.1\r\nHost: knots.example:8443\r\n{named}"
        f"Cookie: vibesoar_session=browser-cookie\r\nConnection: upgrade\r\n{extra}\r\n"
    ).encode()


async def test_each_person_gets_their_own_editor_and_home(served: Served) -> None:
    """The router's secret is the session cookie, and only the router's cookie reaches
    code-server, never the browser's. One request per connection; the host stays for
    code-server's origin check."""
    status, body = await _request(served.port, _get("admin1"))
    assert status == 200
    first = json.loads(body)
    assert first["authenticated"] is True
    assert first["home"] == str(served.layout.home("admin1"))
    assert first["workspace"] == str(served.layout.workspace("admin1"))
    assert first["person"] == "admin1"
    assert "x-knots-editor-person" not in first["headers"]
    assert first["headers"].count("cookie") == 1
    assert first["values"]["connection"] == "close"
    assert first["values"]["host"] == "knots.example:8443"
    status, body = await _request(served.port, _get("admin2"))
    second = json.loads(body)
    assert second["home"] == str(served.layout.home("admin2"))
    assert set(served.router.editors) == {"admin1", "admin2"}
    assert served.router.editors["admin1"].secret != served.router.editors["admin2"].secret
    assert served.layout.home("admin1").stat().st_mode & 0o077 == 0


@pytest.mark.parametrize(
    "raw",
    [
        _get(None),
        _get("Admin1"),
        _get("../admin1"),
        _get("admin1", "X-Knots-Editor-Person: admin2\r\n"),
    ],
    ids=["none", "not-an-id", "traversal", "twice"],
)
async def test_without_one_valid_person_nothing_starts(served: Served, raw: bytes) -> None:
    status, _ = await _request(served.port, raw)
    assert status == 403
    assert served.router.editors == {}


async def test_from_inside_the_container_only_the_health_check(served: Served) -> None:
    served.router.outside = lambda _: False
    status, body = await _request(served.port, b"GET /healthz HTTP/1.1\r\nHost: x\r\n\r\n")
    assert (status, body) == (200, b"ok")
    status, _ = await _request(served.port, _get("admin1"))
    assert status == 403
    assert served.router.editors == {}


async def test_a_websocket_passes_both_ways(served: Served) -> None:
    reader, writer = await asyncio.open_connection("127.0.0.1", served.port)
    writer.write(_get("admin1", "Upgrade: websocket\r\n"))
    await writer.drain()
    head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 30)
    assert head.startswith(b"HTTP/1.1 101")
    writer.write(b"hello")
    await writer.drain()
    assert await asyncio.wait_for(reader.readexactly(5), 10) == b"olleh"
    writer.close()


async def test_a_leaver_is_stopped_and_their_home_wiped(served: Served) -> None:
    assert (await _request(served.port, _get("admin1")))[0] == 200
    credentials = served.layout.home("admin1") / ".claude" / ".credentials.json"
    credentials.parent.mkdir()
    credentials.write_text("{}")
    process = served.router.editors["admin1"].process
    tombstones = served.layout.tombstones()
    tombstones.mkdir()
    (tombstones / "admin1").write_text("2026-11-08T10:00:00+01:00\n")
    (tombstones / "not a person").write_text("")
    assert await served.router.sweep() == ["admin1"]
    assert process.returncode is not None
    assert not served.layout.home("admin1").exists()
    assert sorted(p.name for p in tombstones.iterdir()) == ["not a person"]
    assert served.router.editors == {}


async def test_a_tombstone_is_honoured_before_a_start(served: Served) -> None:
    served.layout.home("admin1").mkdir(parents=True)
    (served.layout.home("admin1") / "left-over").write_text("x")
    served.layout.tombstones().mkdir()
    (served.layout.tombstones() / "admin1").write_text("")
    assert (await _request(served.port, _get("admin1")))[0] == 200
    assert not (served.layout.home("admin1") / "left-over").exists()
    assert not (served.layout.tombstones() / "admin1").exists()


@pytest.mark.parametrize(("switch", "folder"), [("on", "extensions-ai"), ("off", "extensions")])
def test_claude_code_is_loaded_only_with_the_switch_on(
    monkeypatch: pytest.MonkeyPatch, switch: str, folder: str
) -> None:
    monkeypatch.setenv("KNOTS_EDITOR_AI_ASSISTANT", switch)
    argv = people.code_server_argv("admin1", people.Layout())
    assert argv[argv.index("--extensions-dir") + 1] == f"/opt/knots-editor/{folder}"


def test_the_real_command_is_confined_and_offline() -> None:
    layout = people.Layout()
    argv = people.code_server_argv("admin1", layout)
    assert argv[:4] == ["/opt/knots/venv/bin/python", "-I", "-m", "knots_claude.confine"]
    owned = [argv[i + 1] for i, a in enumerate(argv) if a == "--own"]
    assert owned == [
        "/home/knots/people/admin1",
        "/home/knots/drafts/admin1",
        "/tmp/knots-people/admin1",  # noqa: S108 - the container tmpfs
    ]
    for flag in ("--disable-telemetry", "--disable-update-check", "--disable-proxy"):
        assert flag in argv
    assert argv[argv.index("--auth") + 1] == "password"
    assert "--bind-addr" not in argv
    env = people.person_env("admin1", layout, "s" * 64)
    assert env["HOME"] == "/home/knots/people/admin1"
    assert env["PATH"].startswith("/opt/knots-editor/claude/bin:")
    assert set(env) <= {
        *people.PASSED_ENV,
        "HOME",
        "TMPDIR",
        "XDG_RUNTIME_DIR",
        "PATH",
        "KNOTS_EDITOR_PERSON",
        "KNOTS_EDITOR_WORKSPACE",
        "HASHED_PASSWORD",
    }
