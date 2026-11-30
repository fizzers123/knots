"""The reset tunnel of the homelab stack (LV-050), demo only.

``make homelab-reset`` runs ``scripts/demo_reset.sh`` on the host, whose tools (vs-db,
vs-stories, the flows demo) need PostgreSQL and the mock world on a loopback address. The
homelab stack publishes neither, so the reset starts this forwarder in the compose
service ``reset-tunnel`` (profile ``reset``), published on 127.0.0.1 of the host only, and
removes it at the end. ``KNOTS_TUNNEL_ROUTES``: ``<listen port>=<host>:<port>,...``. Each
connection resolves its target anew (containers may be recreated during the reset).
Logs carry ports and counts only, never data.
"""

from __future__ import annotations

import asyncio
import contextlib
import os
import sys
from functools import partial

LISTEN = "0.0.0.0"  # noqa: S104 - inside the container; published on 127.0.0.1 only
CHUNK = 65536


def routes(spec: str) -> list[tuple[int, str, int]]:
    found: list[tuple[int, str, int]] = []
    for item in filter(None, (part.strip() for part in spec.split(","))):
        listen, _, target = item.partition("=")
        host, _, port = target.rpartition(":")
        if not (listen.isdigit() and host and port.isdigit()):
            raise ValueError(f"bad route: {item!r}")
        found.append((int(listen), host, int(port)))
    return found


async def pipe(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    try:
        while data := await reader.read(CHUNK):
            writer.write(data)
            await writer.drain()
        if writer.can_write_eof():
            writer.write_eof()
    except (ConnectionError, OSError):
        pass


async def handle(
    host: str, port: int, client: asyncio.StreamReader, client_w: asyncio.StreamWriter
) -> None:
    try:
        upstream, upstream_w = await asyncio.open_connection(host, port)
    except OSError:
        client_w.close()
        return
    try:
        await asyncio.gather(pipe(client, upstream_w), pipe(upstream, client_w))
    finally:
        for writer in (upstream_w, client_w):
            writer.close()
            with contextlib.suppress(ConnectionError, OSError):
                await writer.wait_closed()


async def serve(spec: str) -> None:
    servers = []
    for listen, host, port in routes(spec):
        server = await asyncio.start_server(partial(handle, host, port), LISTEN, listen)
        servers.append(server)
        sys.stdout.write(f"reset-tunnel: :{listen} -> {host}:{port}\n")
    sys.stdout.flush()
    await asyncio.gather(*(server.serve_forever() for server in servers))


def main() -> None:
    asyncio.run(serve(os.environ.get("KNOTS_TUNNEL_ROUTES", "")))


if __name__ == "__main__":
    main()
