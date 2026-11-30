"""Documents are scanned before anyone can open them (ADR 0023 A5).

``AttachmentScanner`` is the interface the worker calls; two adapters implement it:

- :class:`ClamdScanner`: ClamAV's daemon over its socket protocol (``zINSTREAM``), on a Unix
  socket or TCP, with chunking, a size cap and a timeout. It runs as a separate service and
  takes its signatures from the bank's mirror, so it works air-gapped (NFR-01).
- :class:`MockScanner`: for the demo and the tests; flags the EICAR test string.

A scan never raises for the scanner's sake: an outage, a timeout or a garbled reply is a
``failed`` result with a reason code, which the worker retries (NFR-12).
"""

import asyncio
import contextlib
import re
import struct
import time
from dataclasses import dataclass
from enum import StrEnum
from typing import Protocol, runtime_checkable
from urllib.parse import urlsplit

import structlog

log = structlog.get_logger("vibesoar.attachments")

CHUNK_BYTES = 64 * 1024
MAX_REPLY_BYTES = 4096
MAX_SIGNATURE_CHARS = 200
_SIGNATURE = re.compile(rf"[A-Za-z0-9._:/+\-]{{1,{MAX_SIGNATURE_CHARS}}}")


class ScanOutcome(StrEnum):
    CLEAN = "clean"
    INFECTED = "infected"
    FAILED = "failed"


class ScanFailure(StrEnum):
    """Why a scan failed. A closed set, safe to log."""

    TOO_LARGE = "too_large"
    TIMEOUT = "timeout"
    CONNECTION = "connection"
    SCANNER_ERROR = "scanner_error"
    PROTOCOL = "protocol"
    MOCK = "mock_failure"


@dataclass(frozen=True, slots=True)
class ScanResult:
    """``clean``; ``infected`` with the scanner's signature name; or ``failed`` with a reason."""

    outcome: ScanOutcome
    signature: str | None = None
    failure: ScanFailure | None = None

    @classmethod
    def clean(cls) -> "ScanResult":
        return cls(ScanOutcome.CLEAN)

    @classmethod
    def infected(cls, signature: str) -> "ScanResult":
        return cls(ScanOutcome.INFECTED, signature=_safe_signature(signature))

    @classmethod
    def failed(cls, failure: ScanFailure) -> "ScanResult":
        return cls(ScanOutcome.FAILED, failure=failure)


@runtime_checkable
class AttachmentScanner(Protocol):
    """Scans the bytes of one document. Implementations never raise for a scanner problem."""

    @property
    def scanner_id(self) -> str: ...

    async def scan(self, data: bytes) -> ScanResult: ...


def _safe_signature(signature: str) -> str:
    """A signature name as stored and shown: a bounded token, never free text."""
    match = _SIGNATURE.fullmatch(signature.strip())
    return match.group(0) if match else "unknown-signature"


def _log_result(scanner_id: str, size: int, result: ScanResult, started: float) -> None:
    log.info(
        "attachment.scanned",
        scanner=scanner_id,
        outcome=result.outcome.value,
        signature=result.signature,
        failure=result.failure.value if result.failure else None,
        size=size,
        duration_ms=round((time.monotonic() - started) * 1000),
    )


_EICAR = (
    "X5O!P%@AP[4\\PZX54(P^)7CC)7}$" + "EICAR-STANDARD-" + "ANTIVIRUS-TEST-FILE!" + "$H+H*"
).encode("ascii")
"""The EICAR test string, assembled from pieces so that no file in the repository is itself
an EICAR file (antivirus on developer machines would quarantine it)."""
MOCK_SIGNATURE = "Eicar-Test-Signature"


class MockScanner:
    """Flags the EICAR test string anywhere in the data; everything else is clean.

    ``failures`` makes the first N scans fail (``mock_failure``), for retry tests.
    """

    scanner_id = "mock"

    def __init__(self, failures: int = 0) -> None:
        self._failures = failures
        self.scans = 0

    async def scan(self, data: bytes) -> ScanResult:
        started = time.monotonic()
        self.scans += 1
        if self._failures > 0:
            self._failures -= 1
            result = ScanResult.failed(ScanFailure.MOCK)
        elif _EICAR in data:
            result = ScanResult.infected(MOCK_SIGNATURE)
        else:
            result = ScanResult.clean()
        _log_result(self.scanner_id, len(data), result, started)
        return result


@dataclass(frozen=True, slots=True)
class ClamdAddress:
    """``unix:///run/clamav/clamd.sock`` or ``tcp://clamd:3310``."""

    path: str | None = None
    host: str | None = None
    port: int | None = None

    @classmethod
    def parse(cls, address: str) -> "ClamdAddress":
        parts = urlsplit(address)
        if parts.scheme == "unix" and parts.path and not parts.netloc:
            return cls(path=parts.path)
        if parts.scheme == "tcp" and parts.hostname and parts.port and not parts.path:
            return cls(host=parts.hostname, port=parts.port)
        raise ValueError("clamd address must be unix:///path or tcp://host:port")


class ClamdScanner:
    """ClamAV's ``clamd`` over ``zINSTREAM``: length-prefixed chunks, then a zero chunk."""

    scanner_id = "clamd"

    def __init__(
        self,
        address: ClamdAddress,
        *,
        timeout_seconds: float = 30.0,
        max_bytes: int = 25 * 1024 * 1024,
    ) -> None:
        self._address = address
        self._timeout = timeout_seconds
        self._max_bytes = max_bytes

    async def scan(self, data: bytes) -> ScanResult:
        started = time.monotonic()
        if len(data) > self._max_bytes:
            result = ScanResult.failed(ScanFailure.TOO_LARGE)
        else:
            try:
                async with asyncio.timeout(self._timeout):
                    result = await self._instream(data)
            except TimeoutError:
                result = ScanResult.failed(ScanFailure.TIMEOUT)
            except OSError:
                result = ScanResult.failed(ScanFailure.CONNECTION)
        _log_result(self.scanner_id, len(data), result, started)
        return result

    async def _open(self) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        if self._address.path is not None:
            return await asyncio.open_unix_connection(self._address.path)
        return await asyncio.open_connection(self._address.host, self._address.port)

    async def _instream(self, data: bytes) -> ScanResult:
        reader, writer = await self._open()
        try:
            writer.write(b"zINSTREAM\0")
            for offset in range(0, len(data), CHUNK_BYTES):
                chunk = data[offset : offset + CHUNK_BYTES]
                writer.write(struct.pack(">I", len(chunk)) + chunk)
                await writer.drain()
            writer.write(struct.pack(">I", 0))
            await writer.drain()
            reply = await _read_reply(reader)
        finally:
            writer.close()
            with contextlib.suppress(OSError):
                await writer.wait_closed()
        return _parse_reply(reply)


async def _read_reply(reader: asyncio.StreamReader) -> bytes | None:
    """The reply up to its NUL terminator, or None when it is too long or cut off."""
    reply = bytearray()
    while len(reply) <= MAX_REPLY_BYTES:
        piece = await reader.read(MAX_REPLY_BYTES)
        if not piece:
            return None
        reply += piece
        end = reply.find(b"\0")
        if end >= 0:
            return bytes(reply[:end])
    return None


def _parse_reply(reply: bytes | None) -> ScanResult:
    if reply is None:
        return ScanResult.failed(ScanFailure.PROTOCOL)
    try:
        text = reply.decode("utf-8").strip()
    except UnicodeDecodeError:
        return ScanResult.failed(ScanFailure.PROTOCOL)
    if text.endswith("ERROR"):
        return ScanResult.failed(ScanFailure.SCANNER_ERROR)
    body = text.removeprefix("stream:").strip()
    if body == "OK":
        return ScanResult.clean()
    if body.endswith(" FOUND"):
        return ScanResult.infected(body.removesuffix(" FOUND"))
    return ScanResult.failed(ScanFailure.PROTOCOL)
