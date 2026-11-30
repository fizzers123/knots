"""The httpx transport in front of the instance's connections: the upload body, the
recorder, and the harness's outage switch.

**The upload body.** The Files API takes a file as the raw request body
(``application/octet-stream``). The broker's ``HttpTransport`` sends JSON bodies only, so an
upload is sent through the broker as a body-less ``PUT`` (every check of the broker
applies: admission, the rendered and checked path, the OAuth token, the egress guard, the
retries, the redaction and its log line) and :class:`LandingTransport`, the httpx transport
under it, puts the file's bytes into exactly that request: the ``PUT`` to the path the
broker rendered, inside :func:`upload_body`. Nothing else can carry a body this way. When
``HttpTransport`` gains a raw ``content`` (the contract change of LY-031), the context goes
away and the request stays the same on the wire.

**Pinning.** In a deployment :class:`LandingTransport` wraps the SDK's ``PinnedTransport``
(CG2: every connection to a checked, pinned address); tests wrap the mock world's
in-process transport.

**The recorder** (:class:`Recorder`): every request that left for the backend, as
``Outbound`` (host, the row ids and the column names it carried, never a value), read from
the bytes that actually left: an upload's gzipped NDJSON is opened and its lines' keys
taken. A statement carries no rows, so it is recorded with its host only. The conformance
harness reads it (``field_allowlist``, ``classification_cap``, ``egress_only_instance``).

**The outage switch** (:meth:`Recorder.down`): every request answers 503 without leaving,
as an unavailable workspace would (the harness's ``outage()``).
"""

import gzip
import json
import zlib
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from typing import Final

import httpx

from vibesoar_layers.conformance.harness import Outbound

OCTET_STREAM: Final = "application/octet-stream"
MAX_RECORDED_BYTES: Final = 256 * 1024 * 1024


@dataclass(frozen=True, slots=True)
class _Upload:
    path: str
    data: bytes = field(repr=False)


_UPLOAD: ContextVar[_Upload | None] = ContextVar("vibesoar_layers_databricks_upload", default=None)


@contextmanager
def upload_body(path: str, data: bytes) -> Iterator[None]:
    """Inside the block, the body-less ``PUT`` to ``path`` (the broker's rendered path)
    carries ``data``."""
    token = _UPLOAD.set(_Upload(path, data))
    try:
        yield
    finally:
        _UPLOAD.reset(token)


def _rows(data: bytes) -> tuple[tuple[str, ...], frozenset[str]]:
    """The ids and the column names of an uploaded NDJSON file (gzipped or not)."""
    try:
        content = gzip.decompress(data) if data[:2] == b"\x1f\x8b" else data
    except (OSError, EOFError, zlib.error):
        return (), frozenset({"<not-ndjson>"})
    ids: list[str] = []
    fields: set[str] = set()
    for line in content[:MAX_RECORDED_BYTES].splitlines():
        if not line.strip():
            continue
        try:
            record = json.loads(line)
        except ValueError:
            fields.add("<not-ndjson>")
            continue
        if not isinstance(record, dict):
            fields.add("<not-ndjson>")
            continue
        fields.update(str(k) for k in record)
        identifier = record.get("id", record.get("entity_id"))
        if isinstance(identifier, str):
            ids.append(identifier)
    return tuple(ids), frozenset(fields)


class Recorder:
    """What left for the backend, and the outage switch (see the module docstring)."""

    def __init__(self) -> None:
        self.calls: list[Outbound] = []
        self.uploads = 0
        self._down = False

    def __repr__(self) -> str:
        return f"Recorder(calls={len(self.calls)}, down={self._down})"

    @property
    def is_down(self) -> bool:
        return self._down

    @contextmanager
    def down(self) -> Iterator[None]:
        self._down = True
        try:
            yield
        finally:
            self._down = False

    def record(self, request: httpx.Request, content: bytes | None) -> None:
        host = request.url.host
        if request.method == "PUT" and content is not None:
            ids, fields = _rows(content)
            self.calls.append(Outbound(host=host, ids=ids, fields=fields))
            self.uploads += 1
        else:
            self.calls.append(Outbound(host=host))


class LandingTransport(httpx.AsyncBaseTransport):
    """See the module docstring. ``recorder``: optional (the harness's)."""

    def __init__(self, inner: httpx.AsyncBaseTransport, recorder: Recorder | None = None) -> None:
        self._inner = inner
        self._recorder = recorder

    def __repr__(self) -> str:
        return "LandingTransport()"

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        upload = _UPLOAD.get()
        content: bytes | None = None
        if (
            upload is not None
            and request.method == "PUT"
            and request.url.path.endswith(upload.path)
            and not request.content
        ):
            content = upload.data
            headers = [
                (k, v)
                for k, v in request.headers.multi_items()
                if k.lower() not in {"content-length", "content-type"}
            ]
            headers.append(("Content-Type", OCTET_STREAM))
            request = httpx.Request(
                request.method,
                request.url,
                headers=headers,
                content=content,
                extensions=request.extensions,
            )
        if self._recorder is not None:
            self._recorder.record(request, content)
            if self._recorder.is_down:
                return httpx.Response(
                    503,
                    json={"error_code": "TEMPORARILY_UNAVAILABLE", "message": "unavailable"},
                    request=request,
                )
        return await self._inner.handle_async_request(request)

    async def aclose(self) -> None:
        await self._inner.aclose()
