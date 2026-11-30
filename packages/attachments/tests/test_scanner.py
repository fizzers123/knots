"""ADR 0023 A5: the scanner interface, clamd against a fake clamd server, and the mock."""

import asyncio
import struct
from dataclasses import dataclass, field
from pathlib import Path

import attachment_samples as samples
import pytest

from vibesoar_attachments import (
    AttachmentScanner,
    AttachmentSettings,
    AttachmentSettingsError,
    ClamdAddress,
    ClamdScanner,
    MockScanner,
    ScanFailure,
    ScannerKind,
    ScanOutcome,
    ScanResult,
    build_scanner,
    load_settings,
)
from vibesoar_attachments.scanner import CHUNK_BYTES

FOUR_CHUNKS_OF_256_KIB = bytes(range(256)) * 1024
FOLDER_WITHOUT_DOTENV = Path(__file__).parent


async def _never_answer(reader: asyncio.StreamReader) -> None:
    """Reads until the client gives up, and never answers."""
    await reader.read()


@dataclass
class FakeClamd:
    """Speaks the server side of ``zINSTREAM``; ``reply`` decides the answer."""

    reply: bytes = b"stream: OK\0"
    hang: bool = False
    received: list[bytes] = field(default_factory=list)
    chunks: list[int] = field(default_factory=list)
    commands: list[bytes] = field(default_factory=list)

    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            self.commands.append(await reader.readuntil(b"\0"))
            body = bytearray()
            while True:
                (length,) = struct.unpack(">I", await reader.readexactly(4))
                if length == 0:
                    break
                self.chunks.append(length)
                body += await reader.readexactly(length)
            self.received.append(bytes(body))
            if self.hang:
                await _never_answer(reader)
                return
            writer.write(self.reply)
            await writer.drain()
        finally:
            writer.close()


async def _serve_unix(fake: FakeClamd, path: Path) -> asyncio.Server:
    return await asyncio.start_unix_server(fake.handle, path=str(path))


async def _serve_tcp(fake: FakeClamd) -> tuple[asyncio.Server, ClamdAddress]:
    server = await asyncio.start_server(fake.handle, host="127.0.0.1", port=0)
    port = server.sockets[0].getsockname()[1]
    return server, ClamdAddress.parse(f"tcp://127.0.0.1:{port}")


async def test_clamd_clean_over_unix_socket(tmp_path: Path) -> None:
    fake = FakeClamd()
    path = tmp_path / "clamd.sock"
    async with await _serve_unix(fake, path):
        result = await ClamdScanner(ClamdAddress.parse(f"unix://{path}")).scan(samples.pdf())
    assert result == ScanResult.clean()
    assert fake.commands == [b"zINSTREAM\0"]
    assert fake.received == [samples.pdf()]


async def test_clamd_found_over_tcp() -> None:
    fake = FakeClamd(reply=b"stream: Win.Test.EICAR_HDB-1 FOUND\0")
    server, address = await _serve_tcp(fake)
    async with server:
        result = await ClamdScanner(address).scan(samples.eicar())
    assert result.outcome is ScanOutcome.INFECTED
    assert result.signature == "Win.Test.EICAR_HDB-1"
    assert fake.received == [samples.eicar()]


async def test_clamd_sends_length_prefixed_chunks() -> None:
    data = FOUR_CHUNKS_OF_256_KIB
    fake = FakeClamd()
    server, address = await _serve_tcp(fake)
    async with server:
        result = await ClamdScanner(address).scan(data)
    assert result.outcome is ScanOutcome.CLEAN
    assert fake.chunks == [CHUNK_BYTES] * 4
    assert fake.received == [data]


@pytest.mark.parametrize(
    "reply",
    [
        b"INSTREAM size limit exceeded. ERROR\0",
        b"stream: Can't allocate memory ERROR\0",
    ],
)
async def test_clamd_error_reply_is_failed(reply: bytes) -> None:
    fake = FakeClamd(reply=reply)
    server, address = await _serve_tcp(fake)
    async with server:
        result = await ClamdScanner(address).scan(samples.pdf())
    assert result == ScanResult.failed(ScanFailure.SCANNER_ERROR)


@pytest.mark.parametrize(
    "reply",
    [b"", b"stream: OK", b"stream: something odd\0", b"\xff\xfe\0", b"x" * 5000],
)
async def test_clamd_garbled_reply_is_a_protocol_failure(reply: bytes) -> None:
    fake = FakeClamd(reply=reply)
    server, address = await _serve_tcp(fake)
    async with server:
        result = await ClamdScanner(address).scan(samples.pdf())
    assert result == ScanResult.failed(ScanFailure.PROTOCOL)


async def test_clamd_timeout() -> None:
    fake = FakeClamd(hang=True)
    server, address = await _serve_tcp(fake)
    async with server:
        scanner = ClamdScanner(address, timeout_seconds=0.2)
        result = await scanner.scan(samples.pdf())
    assert result == ScanResult.failed(ScanFailure.TIMEOUT)


async def test_clamd_unreachable_is_a_connection_failure(tmp_path: Path) -> None:
    scanner = ClamdScanner(ClamdAddress(path=str(tmp_path / "missing.sock")))
    assert await scanner.scan(samples.pdf()) == ScanResult.failed(ScanFailure.CONNECTION)


async def test_clamd_size_cap_never_connects(tmp_path: Path) -> None:
    fake = FakeClamd()
    path = tmp_path / "clamd.sock"
    async with await _serve_unix(fake, path):
        scanner = ClamdScanner(ClamdAddress(path=str(path)), max_bytes=1024)
        result = await scanner.scan(bytes(1025))
    assert result == ScanResult.failed(ScanFailure.TOO_LARGE)
    assert fake.commands == []


async def test_signature_names_are_bounded_tokens() -> None:
    fake = FakeClamd(reply=b"stream: <script>alert(1)</script> FOUND\0")
    server, address = await _serve_tcp(fake)
    async with server:
        result = await ClamdScanner(address).scan(samples.pdf())
    assert result.outcome is ScanOutcome.INFECTED
    assert result.signature == "unknown-signature"


async def test_mock_flags_eicar() -> None:
    scanner = MockScanner()
    assert await scanner.scan(samples.eicar()) == ScanResult.infected("Eicar-Test-Signature")
    embedded = b"%PDF-1.7\n" + samples.eicar() + b"\n%%EOF\n"
    assert (await scanner.scan(embedded)).outcome is ScanOutcome.INFECTED
    assert await scanner.scan(samples.pdf()) == ScanResult.clean()
    assert await scanner.scan(samples.eicar()[:-1]) == ScanResult.clean()
    assert scanner.scans == 4


async def test_mock_fails_the_first_scans_on_request() -> None:
    scanner = MockScanner(failures=2)
    assert await scanner.scan(samples.pdf()) == ScanResult.failed(ScanFailure.MOCK)
    assert await scanner.scan(samples.pdf()) == ScanResult.failed(ScanFailure.MOCK)
    assert await scanner.scan(samples.pdf()) == ScanResult.clean()


def test_adapters_implement_the_protocol() -> None:
    assert isinstance(MockScanner(), AttachmentScanner)
    assert isinstance(ClamdScanner(ClamdAddress(path="/run/clamav/clamd.sock")), AttachmentScanner)


def test_settings_default_to_no_scanner(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("VIBESOAR_ATTACHMENT_SCANNER", raising=False)
    settings = AttachmentSettings(_env_file=None)
    assert settings.scanner is ScannerKind.NONE
    assert build_scanner(settings) is None


def test_settings_choose_the_scanner(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("VIBESOAR_ATTACHMENT_SCANNER", "mock")
    assert isinstance(build_scanner(AttachmentSettings(_env_file=None)), MockScanner)
    monkeypatch.setenv("VIBESOAR_ATTACHMENT_SCANNER", "clamd")
    monkeypatch.setenv("VIBESOAR_ATTACHMENT_CLAMD_ADDRESS", "tcp://clamd:3310")
    monkeypatch.setenv("VIBESOAR_ATTACHMENT_CLAMD_TIMEOUT_SECONDS", "5")
    scanner = build_scanner(AttachmentSettings(_env_file=None))
    assert isinstance(scanner, ClamdScanner)
    assert scanner.scanner_id == "clamd"


@pytest.mark.parametrize(
    ("variable", "value"),
    [
        ("VIBESOAR_ATTACHMENT_SCANNER", "virustotal"),
        ("VIBESOAR_ATTACHMENT_CLAMD_ADDRESS", "http://clamd.example:3310"),
        ("VIBESOAR_ATTACHMENT_CLAMD_ADDRESS", "tcp://clamd"),
        ("VIBESOAR_ATTACHMENT_CLAMD_TIMEOUT_SECONDS", "0"),
        ("VIBESOAR_ATTACHMENT_CLAMD_MAX_BYTES", "1024"),
    ],
)
def test_invalid_settings_name_the_variable_not_the_value(
    monkeypatch: pytest.MonkeyPatch, variable: str, value: str
) -> None:
    monkeypatch.chdir(FOLDER_WITHOUT_DOTENV)
    monkeypatch.setenv(variable, value)
    with pytest.raises(AttachmentSettingsError) as caught:
        load_settings()
    assert caught.value.variables == [variable]
    assert value not in str(caught.value)
