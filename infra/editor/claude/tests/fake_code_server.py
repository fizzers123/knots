"""A stand-in for code-server in the router's tests: listens on the Unix socket it is given
and answers every request with what it saw (the request line, the headers, whether the
session cookie matches ``HASHED_PASSWORD``, and the person's environment)."""

import asyncio
import json
import os
import sys


async def answer(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    head = await reader.readuntil(b"\r\n\r\n")
    lines = head.decode().split("\r\n")
    headers = [line.split(":", 1)[0].lower() for line in lines[1:] if line]
    cookie = next(
        (line.split(":", 1)[1].strip() for line in lines[1:] if line.lower().startswith("cookie:")),
        "",
    )
    seen = {
        "line": lines[0],
        "headers": headers,
        "values": {
            line.split(":", 1)[0].lower(): line.split(":", 1)[1].strip()
            for line in lines[1:]
            if ":" in line and not line.lower().startswith("cookie:")
        },
        "authenticated": cookie == f"code-server-session={os.environ.get('HASHED_PASSWORD')}",
        "home": os.environ.get("HOME"),
        "workspace": os.environ.get("KNOTS_EDITOR_WORKSPACE"),
        "person": os.environ.get("KNOTS_EDITOR_PERSON"),
    }
    if "upgrade" in headers:
        writer.write(
            b"HTTP/1.1 101 Switching Protocols\r\nupgrade: websocket\r\nconnection: upgrade\r\n\r\n"
        )
        await writer.drain()
        while data := await reader.read(1024):
            writer.write(data[::-1])
            await writer.drain()
        writer.close()
        return
    body = json.dumps(seen).encode()
    writer.write(
        b"HTTP/1.1 200 OK\r\ncontent-length: %d\r\nconnection: close\r\n\r\n" % len(body) + body
    )
    await writer.drain()
    writer.close()


async def main() -> None:
    server = await asyncio.start_unix_server(answer, sys.argv[1])
    async with server:
        await server.serve_forever()


asyncio.run(main())
