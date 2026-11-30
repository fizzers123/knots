"""The editor's egress proxy (NB-075, ADR 0022 E5): an allowlisting HTTPS forward proxy, the
only way out of the editor container, and only to the hosts of ``allowlist.toml``.

- **CONNECT only, port 443 only.** A plain HTTP request (``GET http://...``) is refused,
  so the proxy never sees a path, a header or a body; it does not terminate TLS.
- **Exact host names** from the reviewed list, case-insensitive; never an IP literal,
  never a wildcard.
- **Public addresses only.** The name is resolved here and every address must be global:
  a name that resolves to a private, loopback, link-local or reserved address is refused
  (no DNS rebinding into the bank's network).
- **Logs host and byte counts only**: one JSON line per tunnel (``host``, ``sent``,
  ``received``, ``seconds``) and per refusal (``host`` when it is a host name, else
  ``invalid``, and a reason code). Never a path, a header, a body or a client address.
- **Bounded:** 128 tunnels at a time, 8 KiB of request head, 10 s to connect, 15 minutes
  without a byte closes a tunnel.

Standard library only (it runs on the pinned ``python`` base image with nothing
installed). ``python3 -I egress_proxy.py --allowlist allowlist.toml [--port 3128]``;
``--check`` lists the hosts and exits; ``sbom`` writes the image's CycloneDX SBOM.
"""

import argparse
import asyncio
import contextlib
import hashlib
import ipaddress
import json
import re
import socket
import sys
import time
import tomllib
import uuid
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Final

HOST: Final = re.compile(r"^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
MAX_HEAD: Final = 8 * 1024
MAX_TUNNELS: Final = 128
CONNECT_SECONDS: Final = 10.0
IDLE_SECONDS: Final = 15 * 60.0
CHUNK: Final = 64 * 1024
PORT: Final = 443
BASE_IMAGE: Final = "python:3.13.18-slim-trixie"
"""The editor image's base (``infra/editor/inputs.toml``): one pinned Python for both."""


def log(event: str, **fields: str | int | float) -> None:
    sys.stdout.write(json.dumps({"event": event, **fields}, separators=(",", ":")) + "\n")
    sys.stdout.flush()


def load_allowlist(path: Path) -> frozenset[str]:
    """The reviewed hosts; refuses a list that is empty or holds anything but plain host
    names with a reason and a source each."""
    data = tomllib.loads(path.read_text())
    entries = data.get("host")
    if set(data) != {"host"} or not isinstance(entries, list) or not entries:
        msg = "the allowlist is a non-empty list of [[host]] entries"
        raise ValueError(msg)
    hosts: set[str] = set()
    for entry in entries:
        if not isinstance(entry, dict) or set(entry) != {"name", "why", "source"}:
            msg = "each [[host]] has exactly name, why and source"
            raise ValueError(msg)
        name, why, source = entry["name"], entry["why"], entry["source"]
        if not isinstance(name, str) or not HOST.match(name) or name in hosts:
            msg = "a host is a plain, lower-case, unique host name"
            raise ValueError(msg)
        if not isinstance(why, str) or len(why) < 10 or not isinstance(source, str):
            msg = "each host names why it is needed and where that is documented"
            raise ValueError(msg)
        if not source.startswith("https://"):
            msg = "the source is a documentation URL"
            raise ValueError(msg)
        hosts.add(name)
    return frozenset(hosts)


def target(line: bytes) -> tuple[str | None, str]:
    """``(host, "")`` for an allowed request line shape, else ``(host or None, reason)``."""
    parts = line.split(b" ")
    if len(parts) != 3 or not parts[2].startswith(b"HTTP/1."):
        return None, "malformed"
    if parts[0] != b"CONNECT":
        return None, "method"
    try:
        authority = parts[1].decode("ascii").lower()
    except UnicodeDecodeError:
        return None, "malformed"
    host, sep, port = authority.rpartition(":")
    if not sep or not HOST.match(host):
        return None, "host"
    if port != str(PORT):
        return host, "port"
    return host, ""


Resolver = Callable[[str], Sequence[str]]


def resolve(host: str) -> list[str]:
    found = socket.getaddrinfo(host, PORT, type=socket.SOCK_STREAM, proto=socket.IPPROTO_TCP)
    return [str(info[4][0]) for info in found]


def public(addresses: Sequence[str]) -> bool:
    if not addresses:
        return False
    for address in addresses:
        ip = ipaddress.ip_address(address)
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        if not ip.is_global or ip.is_multicast:
            return False
    return True


@dataclass
class Proxy:
    hosts: frozenset[str]
    resolver: Resolver = resolve
    port: int = PORT
    """The port tunnels go to (443; the tests use a local one)."""
    allowed_addresses: Callable[[Sequence[str]], bool] = public
    """Every resolved address must be public (the tests accept a local one)."""
    tunnels: asyncio.Semaphore = field(default_factory=lambda: asyncio.Semaphore(MAX_TUNNELS))

    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            await self._handle(reader, writer)
        except (OSError, asyncio.IncompleteReadError, asyncio.LimitOverrunError, TimeoutError):
            pass
        finally:
            writer.close()
            with contextlib.suppress(OSError):
                await writer.wait_closed()

    async def _refuse(
        self, writer: asyncio.StreamWriter, host: str | None, reason: str, status: int = 403
    ) -> None:
        log("refused", host=host or "invalid", reason=reason)
        writer.write(
            f"HTTP/1.1 {status} {'Forbidden' if status == 403 else 'Bad Gateway'}\r\n"
            "content-length: 0\r\nconnection: close\r\n\r\n".encode()
        )
        await writer.drain()

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 30)
        host, reason = target(head.split(b"\r\n", 1)[0])
        if host is None or reason:
            await self._refuse(writer, host, reason)
            return
        if host not in self.hosts:
            await self._refuse(writer, host, "not_allowed")
            return
        try:
            addresses = await asyncio.wait_for(
                asyncio.to_thread(self.resolver, host), CONNECT_SECONDS
            )
        except (OSError, TimeoutError):
            await self._refuse(writer, host, "unresolved", 502)
            return
        if not self.allowed_addresses(addresses):
            await self._refuse(writer, host, "not_public")
            return
        if self.tunnels.locked():
            await self._refuse(writer, host, "busy", 502)
            return
        async with self.tunnels:
            try:
                upstream_reader, upstream_writer = await asyncio.wait_for(
                    asyncio.open_connection(addresses[0], self.port), CONNECT_SECONDS
                )
            except (OSError, TimeoutError):
                await self._refuse(writer, host, "unreachable", 502)
                return
            writer.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
            await writer.drain()
            started = time.monotonic()
            counts = [0, 0]
            await asyncio.gather(
                _pipe(reader, upstream_writer, counts, 0),
                _pipe(upstream_reader, writer, counts, 1),
                return_exceptions=True,
            )
            upstream_writer.close()
            log(
                "tunnel",
                host=host,
                sent=counts[0],
                received=counts[1],
                seconds=round(time.monotonic() - started, 1),
            )


async def _pipe(
    source: asyncio.StreamReader, sink: asyncio.StreamWriter, counts: list[int], index: int
) -> None:
    try:
        while True:
            chunk = await asyncio.wait_for(source.read(CHUNK), IDLE_SECONDS)
            if not chunk:
                break
            counts[index] += len(chunk)
            sink.write(chunk)
            await sink.drain()
    finally:
        with contextlib.suppress(OSError):
            if sink.can_write_eof():
                sink.write_eof()
            else:
                sink.close()


async def serve(proxy: Proxy, port: int) -> None:
    server = await asyncio.start_server(proxy.handle, "0.0.0.0", port, limit=MAX_HEAD)  # noqa: S104 - inside its container, on the internal network only
    log("listening", port=port, hosts=len(proxy.hosts))
    async with server:
        await server.serve_forever()


def sbom(out: Path, image: str) -> None:
    """CycloneDX 1.5 of the egress image: the pinned base and this proxy (stdlib only)."""
    here = Path(__file__).resolve().parent
    files = [here / "egress_proxy.py", here / "allowlist.toml", here / "Dockerfile"]
    document = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "component": {"type": "container", "name": image, "bom-ref": "egress"},
            "tools": [{"name": "egress_proxy.py sbom"}],
        },
        "components": [
            {
                "type": "container",
                "name": "python",
                "version": BASE_IMAGE.split(":", 1)[1],
                "purl": f"pkg:docker/library/python@{BASE_IMAGE.split(':', 1)[1]}",
                "bom-ref": "base",
                "licenses": [{"license": {"id": "PSF-2.0"}}],
            },
            *(
                {
                    "type": "file",
                    "name": f"infra/editor/egress/{f.name}",
                    "bom-ref": f"file:{f.name}",
                    "hashes": [
                        {"alg": "SHA-256", "content": hashlib.sha256(f.read_bytes()).hexdigest()}
                    ],
                }
                for f in files
            ),
        ],
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(document, indent=2) + "\n")


def main(argv: Sequence[str] | None = None) -> int:
    args_in = list(sys.argv[1:] if argv is None else argv)
    if args_in[:1] == ["sbom"]:
        if len(args_in) not in (2, 3):
            sys.stderr.write("usage: egress_proxy.py sbom <out.json> [image]\n")
            return 2
        sbom(Path(args_in[1]), args_in[2] if len(args_in) == 3 else "vibesoar-editor-egress:dev")
        return 0
    parser = argparse.ArgumentParser(prog="egress_proxy.py")
    parser.add_argument("--allowlist", type=Path, required=True)
    parser.add_argument("--port", type=int, default=3128)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args(args_in)
    hosts = load_allowlist(args.allowlist)
    if args.check:
        sys.stdout.write("\n".join(sorted(hosts)) + "\n")
        return 0
    asyncio.run(serve(Proxy(hosts), args.port))
    return 0


if __name__ == "__main__":  # pragma: no cover - the script entry point, tests call main()
    raise SystemExit(main())
