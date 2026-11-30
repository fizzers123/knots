"""Envelopes and the paging strategies (ADR 0018 CG3, CG5, CG8).

The strategies are a closed set in code (``plan.PagingStrategy``); content picks one and
names its keys, the ceilings are code (``plan.MAX_PAGES``, ``plan.MAX_PAGE_SIZE``):

- ``none``: one request;
- ``next_link``: follow the envelope's next link. The link must be relative to the
  instance's base URL, or absolute on the **same origin**; its path must be the rendered
  path of the first request; its query may carry only the strategy's ``keep`` keys
  (today's ``RemoteConnector._next``, generalised). Only the link's checked query is
  sent: the path stays the broker's own;
- ``skip_top``: the skip parameter advances by the page size until a page is short;
- ``statement_chunks`` (LY-032): a SQL statement's result (Databricks' Statement Execution
  API, ``INLINE`` and ``JSON_ARRAY``). The first answer must be ``SUCCEEDED``; its rows are
  ``result.data_array``, keyed by the manifest's column names (each a lowercase name,
  every row as long as the schema), ``truncated`` is ``manifest.truncated``. Each next
  chunk link must name **this** statement's next chunk below the request's own path,
  ``<path>/<statement id>/result/chunks/<n>``, relative or on the same origin, with no
  query (CG3); the broker then sends a ``GET`` to that path, never the link as given.

These functions are pure; the session (``broker.py``) sends the pages.
"""

import re
from dataclasses import dataclass
from typing import Final
from urllib.parse import parse_qsl, urlsplit

from pydantic import TypeAdapter, ValidationError

from vibesoar_connector_sdk.broker.mapping import MISSING, get_pointer
from vibesoar_connector_sdk.broker.refusals import BrokerRefusal
from vibesoar_connector_sdk.plan import Envelope
from vibesoar_contracts.base import JsonValue

_RECORDS: TypeAdapter[list[dict[str, JsonValue]]] = TypeAdapter(list[dict[str, JsonValue]])
_ROWS: TypeAdapter[list[list[JsonValue]]] = TypeAdapter(list[list[JsonValue]])
DEFAULT_PORTS: Final = {"http": 80, "https": 443}
STATEMENT_SUCCEEDED: Final = "SUCCEEDED"
_STATEMENT_ID = re.compile(r"^[A-Za-z0-9-]{1,64}$")
_COLUMN = re.compile(r"^[a-z_][a-z0-9_]{0,63}$")
MAX_COLUMNS: Final = 64


class PagingRefused(Exception):  # noqa: N818 - a refusal, carried as its code
    def __init__(self, code: BrokerRefusal, detail: str | None = None) -> None:
        super().__init__(code.value)
        self.code = code
        self.detail = detail


@dataclass(frozen=True, repr=False)
class Page:
    """One unwrapped answer: its records, its next link and its ``truncated`` flag."""

    items: list[dict[str, JsonValue]]
    next_link: str | None
    truncated: bool
    body: JsonValue

    def __repr__(self) -> str:
        return f"Page(items={len(self.items)}, next={self.next_link is not None})"


def unwrap(envelope: Envelope, body: JsonValue) -> Page:
    """Records, the next link and ``truncated``. Errors name the envelope's field only."""
    if not isinstance(body, dict) or envelope.items_field not in body:
        raise PagingRefused(BrokerRefusal.ENVELOPE_INVALID, envelope.items_field)
    try:
        items = _RECORDS.validate_python(body[envelope.items_field])
    except ValidationError:
        raise PagingRefused(BrokerRefusal.ENVELOPE_INVALID, envelope.items_field) from None
    next_link: str | None = None
    if envelope.next_link_field is not None:
        raw = body.get(envelope.next_link_field)
        if raw is not None and not isinstance(raw, str):
            raise PagingRefused(BrokerRefusal.ENVELOPE_INVALID, envelope.next_link_field)
        next_link = raw
    truncated = False
    if envelope.truncated_pointer is not None:
        flag = get_pointer(body, envelope.truncated_pointer)
        if flag is not MISSING:
            if not isinstance(flag, bool):
                raise PagingRefused(BrokerRefusal.ENVELOPE_INVALID, "truncated")
            truncated = flag
    return Page(items=items, next_link=next_link, truncated=truncated, body=body)


@dataclass(frozen=True, repr=False)
class StatementPage:
    """One answer of a statement: its records, the next chunk index and ``truncated``."""

    statement_id: str
    columns: tuple[str, ...]
    items: list[dict[str, JsonValue]]
    next_link: str | None
    next_index: int | None
    truncated: bool

    def __repr__(self) -> str:
        return f"StatementPage(items={len(self.items)}, next={self.next_index})"


def _records(columns: tuple[str, ...], raw: JsonValue) -> list[dict[str, JsonValue]]:
    try:
        rows = _ROWS.validate_python([] if raw is None else raw)
    except ValidationError:
        raise PagingRefused(BrokerRefusal.ENVELOPE_INVALID, "data_array") from None
    if any(len(row) != len(columns) for row in rows):
        raise PagingRefused(BrokerRefusal.ENVELOPE_INVALID, "data_array")
    return [dict(zip(columns, row, strict=True)) for row in rows]


def _chunk_fields(chunk: JsonValue) -> tuple[JsonValue, str | None, int | None]:
    if not isinstance(chunk, dict):
        raise PagingRefused(BrokerRefusal.ENVELOPE_INVALID, "result")
    link = chunk.get("next_chunk_internal_link")
    index = chunk.get("next_chunk_index")
    if link is not None and not isinstance(link, str):
        raise PagingRefused(BrokerRefusal.ENVELOPE_INVALID, "next_chunk_internal_link")
    if (link is None) != (index is None) or (
        index is not None and (isinstance(index, bool) or not isinstance(index, int) or index < 1)
    ):
        raise PagingRefused(BrokerRefusal.ENVELOPE_INVALID, "next_chunk_index")
    return chunk.get("data_array"), link, index if isinstance(index, int) else None


def unwrap_statement(body: JsonValue) -> StatementPage:
    """The first answer of a statement: ``SUCCEEDED``, its columns, rows and next chunk."""
    if not isinstance(body, dict):
        raise PagingRefused(BrokerRefusal.ENVELOPE_INVALID, "statement")
    statement_id = body.get("statement_id")
    status = body.get("status")
    state = status.get("state") if isinstance(status, dict) else None
    if not isinstance(statement_id, str) or not _STATEMENT_ID.fullmatch(statement_id):
        raise PagingRefused(BrokerRefusal.ENVELOPE_INVALID, "statement_id")
    if state != STATEMENT_SUCCEEDED:
        raise PagingRefused(BrokerRefusal.ENVELOPE_INVALID, "status.state")
    manifest = body.get("manifest")
    schema = manifest.get("schema") if isinstance(manifest, dict) else None
    raw_columns = schema.get("columns") if isinstance(schema, dict) else None
    if not isinstance(manifest, dict) or not isinstance(raw_columns, list):
        raise PagingRefused(BrokerRefusal.ENVELOPE_INVALID, "manifest")
    names: list[str] = []
    for column in raw_columns[: MAX_COLUMNS + 1]:
        name = column.get("name") if isinstance(column, dict) else None
        if not isinstance(name, str) or not _COLUMN.fullmatch(name) or name in names:
            raise PagingRefused(BrokerRefusal.ENVELOPE_INVALID, "manifest.schema.columns")
        names.append(name)
    if not names or len(names) > MAX_COLUMNS:
        raise PagingRefused(BrokerRefusal.ENVELOPE_INVALID, "manifest.schema.columns")
    truncated = manifest.get("truncated", False)
    if not isinstance(truncated, bool):
        raise PagingRefused(BrokerRefusal.ENVELOPE_INVALID, "truncated")
    columns = tuple(names)
    result = body.get("result", {"data_array": []})
    rows, link, index = _chunk_fields(result)
    return StatementPage(statement_id, columns, _records(columns, rows), link, index, truncated)


def unwrap_chunk(page: StatementPage, body: JsonValue, index: int) -> StatementPage:
    """A next chunk of the same statement: its rows under the first answer's columns."""
    if not isinstance(body, dict) or body.get("chunk_index") != index:
        raise PagingRefused(BrokerRefusal.ENVELOPE_INVALID, "chunk_index")
    rows, link, next_index = _chunk_fields(body)
    if next_index is not None and next_index != index + 1:
        raise PagingRefused(BrokerRefusal.ENVELOPE_INVALID, "next_chunk_index")
    return StatementPage(
        page.statement_id,
        page.columns,
        _records(page.columns, rows),
        link,
        next_index,
        page.truncated,
    )


def chunk_path(link: str, *, base_url: str, path: str, statement_id: str, index: int) -> str:
    """The path (below the base URL) of a checked next chunk link (CG3): exactly
    ``<path>/<statement id>/result/chunks/<index>``, relative or origin-absolute or on the
    same origin, no query, no fragment. ``next_link_refused`` otherwise."""
    expected = f"{path}/{statement_id}/result/chunks/{index}"
    try:
        parts = urlsplit(link)
        base = urlsplit(base_url)
        link_port, base_port = parts.port, base.port
    except ValueError:
        raise PagingRefused(BrokerRefusal.NEXT_LINK_REFUSED) from None
    if parts.query or parts.fragment or parts.username is not None or parts.password is not None:
        raise PagingRefused(BrokerRefusal.NEXT_LINK_REFUSED)
    if parts.scheme or parts.netloc:
        same_origin = (
            parts.scheme == base.scheme
            and parts.hostname is not None
            and parts.hostname == base.hostname
            and _port(parts.scheme, link_port) == _port(base.scheme, base_port)
        )
        if not same_origin:
            raise PagingRefused(BrokerRefusal.NEXT_LINK_REFUSED)
    if parts.path not in {expected, base.path.rstrip("/") + expected}:
        raise PagingRefused(BrokerRefusal.NEXT_LINK_REFUSED)
    return expected


def _port(scheme: str, port: int | None) -> int | None:
    return port if port is not None else DEFAULT_PORTS.get(scheme)


def next_link_query(
    link: str, *, base_url: str, path: str, keep: tuple[str, ...]
) -> dict[str, str]:
    """The query of a checked next link (CG3); ``next_link_refused`` otherwise."""
    try:
        parts = urlsplit(link)
        base = urlsplit(base_url)
        link_port, base_port = parts.port, base.port
    except ValueError:
        raise PagingRefused(BrokerRefusal.NEXT_LINK_REFUSED) from None
    if parts.fragment or parts.username is not None or parts.password is not None:
        raise PagingRefused(BrokerRefusal.NEXT_LINK_REFUSED)
    if parts.scheme or parts.netloc:
        same_origin = (
            parts.scheme == base.scheme
            and parts.hostname is not None
            and parts.hostname == base.hostname
            and _port(parts.scheme, link_port) == _port(base.scheme, base_port)
        )
        expected = base.path.rstrip("/") + path
        if not same_origin or parts.path != expected:
            raise PagingRefused(BrokerRefusal.NEXT_LINK_REFUSED)
    elif parts.path != path:
        raise PagingRefused(BrokerRefusal.NEXT_LINK_REFUSED)
    pairs = parse_qsl(parts.query, keep_blank_values=False)
    if any(key not in keep for key, _ in pairs):
        raise PagingRefused(BrokerRefusal.NEXT_LINK_REFUSED)
    return dict(pairs)


__all__ = [
    "DEFAULT_PORTS",
    "Page",
    "PagingRefused",
    "StatementPage",
    "chunk_path",
    "next_link_query",
    "unwrap",
    "unwrap_chunk",
    "unwrap_statement",
]
