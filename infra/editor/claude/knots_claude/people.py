"""The person router of the editor container (NB-075, ADR 0022 E1 and E5): one code-server
per person, each with that person's own editor home, behind one port.

With the assistant on, the container's port 8080 is this router, not code-server. nginx's
guard (``GET /editor/access``) names the person in ``X-Knots-Editor-Person`` and nginx
overwrites whatever a client sent there. For each request the router:

1. refuses everything that does not come from outside the container (a process inside the
   container cannot pretend to be nginx), and every request without a valid person;
2. starts the person's code-server on first use, confined to that person
   (``confine.py``): ``HOME=/home/knots/people/<person>`` (the Claude sign-in lives there
   and nowhere else), the drafts folder ``/home/knots/drafts/<person>``, its own
   temporary folder, on a Unix socket, with a random session secret only the router and
   that code-server know (``--auth password`` with ``HASHED_PASSWORD``);
3. passes the request to it with the secret as its session cookie and the person header
   removed, and then the bytes both ways (websockets included).

Each person's code-server stops after the idle time (``KNOTS_EDITOR_IDLE_MINUTES``) as the
single editor did. **Leavers:** a tombstone ``/home/knots/drafts/.leavers/<person>`` (the
API's ``request_home_wipe``, called by the leaver process) makes the router stop that
person's editor, delete their editor home and temporary folder and remove the tombstone.
It checks every 30 seconds and before every start, and refuses the person until done.

Logs: one JSON line per start, stop, wipe and refusal, with the person's id and a reason
code. Never a path, a header value other than the person, a cookie or a body.
"""

import asyncio
import contextlib
import ipaddress
import json
import os
import re
import secrets
import shutil
import signal
import sys
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Final

PERSON_HEADER: Final = b"x-knots-editor-person"
COOKIE: Final = "code-server-session"
PERSON: Final = re.compile(r"^[a-z][a-z0-9_.-]{1,63}$")
MAX_HEAD: Final = 64 * 1024
MAX_HEADERS: Final = 100
START_SECONDS: Final = 30.0
WIPE_SECONDS: Final = 30.0
CHUNK: Final = 64 * 1024
OFFLINE_EDITOR_SETTINGS: Final = Path("/opt/knots-editor/settings.json")
"""NB-073: offline, no telemetry."""
CLAUDE_CODE_EDITOR_SETTINGS: Final = Path("/opt/knots-editor/claude/editor-settings.json")
"""NB-075: Claude Code's editor settings."""
SETTINGS: Final = (OFFLINE_EDITOR_SETTINGS, CLAUDE_CODE_EDITOR_SETTINGS)


def log(event: str, **fields: str | int) -> None:
    sys.stdout.write(json.dumps({"event": event, **fields}) + "\n")
    sys.stdout.flush()


@dataclass(frozen=True)
class Layout:
    """Where each person's things are; the tests use a temporary folder."""

    homes: Path = Path("/home/knots/people")
    drafts: Path = Path("/home/knots/drafts")
    run: Path = Path("/tmp/knots-people")  # noqa: S108 - the container's private tmpfs

    def home(self, person: str) -> Path:
        return self.homes / person

    def workspace(self, person: str) -> Path:
        return self.drafts / person

    def scratch(self, person: str) -> Path:
        return self.run / person

    def socket(self, person: str) -> Path:
        return self.scratch(person) / "code-server.sock"

    def tombstones(self) -> Path:
        return self.drafts / ".leavers"


@dataclass
class Editor:
    person: str
    process: asyncio.subprocess.Process
    secret: str


Command = Callable[[str, Layout], Sequence[str]]


def code_server_argv(person: str, layout: Layout) -> list[str]:
    """The person's code-server, confined (``confine.py``), as NB-073's entrypoint runs the
    single one: no telemetry, no update check, no port proxy, the image's extensions."""
    idle = int(os.environ.get("KNOTS_EDITOR_IDLE_MINUTES", "15"))
    if not 2 <= idle <= 480:
        idle = 15
    ai = os.environ.get("KNOTS_EDITOR_AI_ASSISTANT", "off") == "on"
    home = layout.home(person)
    return [
        "/opt/knots/venv/bin/python",
        "-I",
        "-m",
        "knots_claude.confine",
        "--own",
        str(home),
        "--own",
        str(layout.workspace(person)),
        "--own",
        str(layout.scratch(person)),
        "--",
        "/opt/code-server/bin/code-server",
        "--socket",
        str(layout.socket(person)),
        "--socket-mode",
        "600",
        "--auth",
        "password",
        "--disable-telemetry",
        "--disable-update-check",
        "--disable-workspace-trust",
        "--disable-getting-started-override",
        "--disable-proxy",
        "--idle-timeout-seconds",
        str(idle * 60),
        "--extensions-dir",
        "/opt/knots-editor/extensions-ai" if ai else "/opt/knots-editor/extensions",
        "--user-data-dir",
        str(home / ".local" / "share" / "code-server"),
        "--app-name",
        "KNOTS",
        str(layout.workspace(person)),
    ]


PASSED_ENV: Final = (
    "HTTPS_PROXY",
    "https_proxy",
    "NO_PROXY",
    "no_proxy",
    "EXTENSIONS_GALLERY",
    "PYTHONDONTWRITEBYTECODE",
    "PYTHONUNBUFFERED",
    "KNOTS_EDITOR_AI_ASSISTANT",
    "LANG",
)


def person_env(person: str, layout: Layout, secret: str) -> dict[str, str]:
    """The environment of a person's code-server. code-server reads ``HASHED_PASSWORD`` and
    removes it from its own environment, so nothing it starts inherits it (code-server's
    cli.ts)."""
    home = layout.home(person)
    tmp = layout.scratch(person) / "tmp"
    env = {k: os.environ[k] for k in PASSED_ENV if k in os.environ}
    return env | {
        "HOME": str(home),
        "TMPDIR": str(tmp),
        "XDG_RUNTIME_DIR": str(tmp),
        "PATH": "/opt/knots-editor/claude/bin:/usr/local/bin:/usr/bin:/bin",
        "KNOTS_EDITOR_PERSON": person,
        "KNOTS_EDITOR_WORKSPACE": str(layout.workspace(person)),
        "HASHED_PASSWORD": secret,
    }


def prepare(person: str, layout: Layout) -> None:
    """The person's folders, and the image's editor settings merged over theirs (as
    NB-073's entrypoint does for the single editor). The drafts folder is group writable,
    because the API writes the person's worktrees there; a folder the API made itself
    stays as it made it."""
    home = layout.home(person)
    for folder in (home, layout.workspace(person), layout.scratch(person) / "tmp"):
        folder.mkdir(mode=0o700, parents=True, exist_ok=True)
        if folder.is_symlink():
            msg = "a person's folder is a link"
            raise OSError(msg)
    with contextlib.suppress(PermissionError):
        layout.workspace(person).chmod(0o770)
    data = home / ".local" / "share" / "code-server"
    for sub in ("Machine", "User"):
        (data / sub).mkdir(mode=0o700, parents=True, exist_ok=True)
    enforced: dict[str, object] = {}
    for source in SETTINGS:
        if source.is_file():
            enforced |= json.loads(source.read_text())
    if enforced:
        (data / "Machine" / "settings.json").write_text(json.dumps(enforced, indent=2))
        user = data / "User" / "settings.json"
        try:
            current = json.loads(user.read_text()) if user.is_file() else {}
        except ValueError:
            current = {}
        merged = (current if isinstance(current, dict) else {}) | enforced
        user.write_text(json.dumps(merged, indent=2) + "\n")


def wipe(person: str, layout: Layout) -> None:
    """Delete the person's editor home and temporary folder; never follows a link
    (``shutil.rmtree`` works on file descriptors on Linux)."""
    for folder in (layout.home(person), layout.scratch(person)):
        if folder.is_symlink():
            folder.unlink()
        elif folder.exists():
            shutil.rmtree(folder)


@dataclass
class Router:
    layout: Layout = field(default_factory=Layout)
    command: Command = code_server_argv
    outside: Callable[[asyncio.StreamWriter], bool] = field(
        default=lambda writer: not _from_inside(writer)
    )
    """Whether a connection comes from outside the container (nginx); the tests replace it."""
    editors: dict[str, Editor] = field(default_factory=dict)
    locks: dict[str, asyncio.Lock] = field(default_factory=dict)

    def tombstoned(self, person: str) -> bool:
        return (self.layout.tombstones() / person).exists()

    async def stop(self, person: str) -> None:
        editor = self.editors.pop(person, None)
        if editor is None or editor.process.returncode is not None:
            return
        with contextlib.suppress(ProcessLookupError):
            os.killpg(editor.process.pid, signal.SIGTERM)
        try:
            await asyncio.wait_for(editor.process.wait(), 10)
        except TimeoutError:
            with contextlib.suppress(ProcessLookupError):
                os.killpg(editor.process.pid, signal.SIGKILL)
            await editor.process.wait()

    async def sweep(self) -> list[str]:
        """Wipe every tombstoned person; returns who."""
        folder = self.layout.tombstones()
        try:
            names = sorted(os.listdir(folder))
        except OSError:
            return []
        done: list[str] = []
        for name in names:
            if not PERSON.match(name):
                continue
            async with self.locks.setdefault(name, asyncio.Lock()):
                await self.stop(name)
                await asyncio.to_thread(wipe, name, self.layout)
                with contextlib.suppress(FileNotFoundError):
                    (folder / name).unlink()
            log("editor_home_wiped", person=name)
            done.append(name)
        return done

    async def sweeper(self) -> None:
        while True:
            await asyncio.sleep(WIPE_SECONDS)
            try:
                await self.sweep()
            except OSError as error:
                log("editor_sweep_failed", reason=type(error).__name__)

    async def editor(self, person: str) -> Editor:
        async with self.locks.setdefault(person, asyncio.Lock()):
            if self.tombstoned(person):
                await self.stop(person)
                await asyncio.to_thread(wipe, person, self.layout)
                with contextlib.suppress(FileNotFoundError):
                    (self.layout.tombstones() / person).unlink()
                log("editor_home_wiped", person=person)
            current = self.editors.get(person)
            if current is not None and current.process.returncode is None:
                return current
            await asyncio.to_thread(prepare, person, self.layout)
            path = self.layout.socket(person)
            path.unlink(missing_ok=True)
            secret = secrets.token_hex(32)
            argv = list(self.command(person, self.layout))
            process = await asyncio.create_subprocess_exec(
                *argv,
                env=person_env(person, self.layout, secret),
                cwd=str(self.layout.home(person)),
                stdin=asyncio.subprocess.DEVNULL,
                start_new_session=True,
            )
            editor = Editor(person, process, secret)
            self.editors[person] = editor
            deadline = time.monotonic() + START_SECONDS
            while time.monotonic() < deadline and process.returncode is None:
                if await _accepts(path):
                    log("editor_started", person=person)
                    return editor
                await asyncio.sleep(0.1)
            await self.stop(person)
            log("editor_start_failed", person=person)
            msg = "the editor did not start"
            raise OSError(msg)

    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            await self._handle(reader, writer)
        except (OSError, asyncio.IncompleteReadError, asyncio.LimitOverrunError, TimeoutError):
            pass
        finally:
            writer.close()
            with contextlib.suppress(OSError):
                await writer.wait_closed()

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 30)
        request = parse_head(head)
        if request is None:
            await _answer(writer, 400, "bad request")
            return
        line, headers = request
        local = not self.outside(writer)
        if local and line.split(b" ")[1:2] == [b"/healthz"]:
            await _answer(writer, 200, "ok")
            return
        person = _header(headers, PERSON_HEADER)
        if local or person is None or not PERSON.match(person):
            log("editor_refused", reason="local" if local else "no_person")
            await _answer(writer, 403, "forbidden")
            return
        try:
            editor = await self.editor(person)
        except OSError:
            await _answer(writer, 503, "the editor is not available")
            return
        upstream_reader, upstream_writer = await asyncio.open_unix_connection(
            str(self.layout.socket(person)), limit=MAX_HEAD
        )
        upstream_writer.write(rewrite(line, headers, editor.secret))
        await upstream_writer.drain()
        await asyncio.gather(
            _pipe(reader, upstream_writer), _pipe(upstream_reader, writer), return_exceptions=True
        )

    async def serve(self, host: str = "0.0.0.0", port: int = 8080) -> None:  # noqa: S104 - inside the container, nginx is the only way in
        self.layout.run.mkdir(mode=0o700, parents=True, exist_ok=True)
        await self.sweep()
        server = await asyncio.start_server(self.handle, host, port, limit=MAX_HEAD)
        sweeper = asyncio.create_task(self.sweeper())
        stop = asyncio.Event()
        loop = asyncio.get_running_loop()
        for number in (signal.SIGTERM, signal.SIGINT):
            loop.add_signal_handler(number, stop.set)
        log("router_listening", port=port)
        async with server:
            await stop.wait()
        sweeper.cancel()
        for person in list(self.editors):
            await self.stop(person)


Headers = list[tuple[bytes, bytes]]


def parse_head(head: bytes) -> tuple[bytes, Headers] | None:
    lines = head[:-4].split(b"\r\n")
    line = lines[0]
    parts = line.split(b" ")
    if len(parts) != 3 or not parts[2].startswith(b"HTTP/1.") or not parts[1].startswith(b"/"):
        return None
    headers: Headers = []
    for raw in lines[1:]:
        name, sep, value = raw.partition(b":")
        if not sep or not name or name != name.strip() or b" " in name:
            return None
        headers.append((name.lower(), value.strip()))
    if len(headers) > MAX_HEADERS:
        return None
    return line, headers


def _header(headers: Headers, name: bytes) -> str | None:
    found = [v for n, v in headers if n == name]
    if len(found) != 1:
        return None
    try:
        return found[0].decode("ascii")
    except UnicodeDecodeError:
        return None


def rewrite(line: bytes, headers: Headers, secret: str) -> bytes:
    """The request for the person's code-server: their session cookie only (nginx already
    drops the browser's cookies), no person header, and ``Connection: close`` unless it is
    a websocket upgrade, so one connection carries one request."""
    upgrade = any(n == b"upgrade" for n, _ in headers)
    kept = [
        (n, v)
        for n, v in headers
        if n not in (PERSON_HEADER, b"cookie")
        and (upgrade or n not in (b"connection", b"keep-alive"))
    ]
    kept.append((b"cookie", f"{COOKIE}={secret}".encode()))
    if not upgrade:
        kept.append((b"connection", b"close"))
    return line + b"\r\n" + b"".join(n + b": " + v + b"\r\n" for n, v in kept) + b"\r\n"


def _from_inside(writer: asyncio.StreamWriter) -> bool:
    """A peer on this container's own addresses or loopback: not nginx."""
    peer = writer.get_extra_info("peername")
    own = writer.get_extra_info("sockname")
    if not isinstance(peer, tuple) or not isinstance(own, tuple):
        return True
    try:
        address = ipaddress.ip_address(str(peer[0]))
    except ValueError:
        return True
    return address.is_loopback or str(peer[0]) == str(own[0])


async def _accepts(path: Path) -> bool:
    try:
        _, writer = await asyncio.open_unix_connection(str(path))
    except OSError:
        return False
    writer.close()
    with contextlib.suppress(OSError):
        await writer.wait_closed()
    return True


async def _pipe(source: asyncio.StreamReader, sink: asyncio.StreamWriter) -> None:
    try:
        while chunk := await source.read(CHUNK):
            sink.write(chunk)
            await sink.drain()
    finally:
        with contextlib.suppress(OSError):
            if sink.can_write_eof():
                sink.write_eof()
            else:
                sink.close()


async def _answer(writer: asyncio.StreamWriter, status: int, text: str) -> None:
    body = text.encode()
    reason = {200: "OK", 400: "Bad Request", 403: "Forbidden", 503: "Service Unavailable"}
    writer.write(
        f"HTTP/1.1 {status} {reason[status]}\r\ncontent-type: text/plain\r\n"
        f"content-length: {len(body)}\r\nconnection: close\r\n\r\n".encode()
        + body
    )
    await writer.drain()


def main(argv: Sequence[str] | None = None) -> int:
    del argv
    asyncio.run(Router().serve())
    return 0


if __name__ == "__main__":  # pragma: no cover - the script entry point, tests call main()
    raise SystemExit(main())
