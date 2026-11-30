"""Shipped files: gzipped NDJSON, content-addressed, at most ``max_file_bytes`` each.

A Bronze file holds the rows of one source and one UTC hour (the slice), in the order of
the spool (``received_at``, ``id``), cut into pieces of at most ``max_file_bytes`` of
NDJSON. It is named ``<first id>-<last id>-<sha256>.ndjson.gz`` (the SHA-256 of the NDJSON,
so the name is the content) and lands at ``<source>/<day>/<name>`` of the landing volume
(LY-033's layout). The gzip header carries no time and no name, so the same rows always
give the same bytes: a retry overwrites the same file with the same content, and the
ingest job (``COPY INTO``) loads a path once.
"""

import gzip
import hashlib
import json
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime

from pydantic import JsonValue

from vibesoar_layers.bronze import hour_of
from vibesoar_layers.export import BronzeExportRow, ndjson_line


@dataclass(frozen=True, slots=True)
class LandingFile:
    """One file to upload: where it goes, its rows' ids, and its bytes."""

    folder: str
    """The source id (Bronze) or the Silver table."""
    day: str
    name: str
    sha256: str
    rows: int
    first_id: str
    last_id: str
    hour: datetime | None
    data: bytes = field(repr=False)


def gzipped(content: bytes) -> bytes:
    """Deterministic gzip: no time, no file name in the header."""
    return gzip.compress(content, compresslevel=6, mtime=0)


def json_line(record: Mapping[str, JsonValue]) -> bytes:
    return (
        json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
        + b"\n"
    )


def _pieces(lines: Sequence[bytes], max_bytes: int) -> list[list[int]]:
    """Indexes of ``lines`` cut into runs of at most ``max_bytes`` (a line never splits)."""
    pieces: list[list[int]] = []
    current: list[int] = []
    size = 0
    for index, line in enumerate(lines):
        if current and size + len(line) > max_bytes:
            pieces.append(current)
            current, size = [], 0
        current.append(index)
        size += len(line)
    if current:
        pieces.append(current)
    return pieces


def bronze_files(rows: Iterable[BronzeExportRow], max_bytes: int) -> list[LandingFile]:
    """The files of ``rows``: one slice per source and hour, cut by size."""
    slices: dict[tuple[str, datetime], list[BronzeExportRow]] = {}
    for row in rows:
        slices.setdefault((row.source_id, hour_of(row.received_at)), []).append(row)
    files: list[LandingFile] = []
    for (source, hour), members in sorted(slices.items()):
        members.sort(key=lambda r: (r.received_at, r.id))
        lines = [ndjson_line(r) for r in members]
        for piece in _pieces(lines, max_bytes):
            content = b"".join(lines[i] for i in piece)
            sha = hashlib.sha256(content).hexdigest()
            first, last = members[piece[0]].id, members[piece[-1]].id
            files.append(
                LandingFile(
                    folder=source,
                    day=hour.date().isoformat(),
                    name=f"{first}-{last}-{sha}.ndjson.gz",
                    sha256=sha,
                    rows=len(piece),
                    first_id=first,
                    last_id=last,
                    hour=hour,
                    data=gzipped(content),
                )
            )
    return files


def silver_files(
    table: str, day: str, records: Sequence[Mapping[str, JsonValue]], max_bytes: int, key: str
) -> list[LandingFile]:
    """The files of one Silver table and day; ``key`` names each record's id column."""
    lines = [json_line(r) for r in records]
    files: list[LandingFile] = []
    for piece in _pieces(lines, max_bytes):
        content = b"".join(lines[i] for i in piece)
        sha = hashlib.sha256(content).hexdigest()
        files.append(
            LandingFile(
                folder=table,
                day=day,
                name=f"{table}-{sha}.ndjson.gz",
                sha256=sha,
                rows=len(piece),
                first_id=str(records[piece[0]][key]),
                last_id=str(records[piece[-1]][key]),
                hour=None,
                data=gzipped(content),
            )
        )
    return files
