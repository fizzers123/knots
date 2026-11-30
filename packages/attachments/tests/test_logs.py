"""No file content or name in any log line (ADR 0023 A7, NFR-07, NFR-15)."""

import asyncio
import logging
import struct

import attachment_samples as samples
import pytest
from structlog.testing import capture_logs

from vibesoar_attachments import (
    AttachmentRefusedError,
    ClamdAddress,
    ClamdScanner,
    MockScanner,
    reencode_image,
    sniff,
)

NAME_MARK = "Q3-salaries-rkeller"
CONTENT_MARK = b"CONTENT-MARK-7f3a"


async def _clamd_chunks(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    await reader.readuntil(b"\0")
    while length := struct.unpack(">I", await reader.readexactly(4))[0]:
        await reader.readexactly(length)
    writer.write(b"stream: Win.Test.EICAR_HDB-1 FOUND\0")
    await writer.drain()
    writer.close()


async def test_no_name_or_content_in_logs(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.DEBUG)
    text = b"notes " + CONTENT_MARK + b"\n"
    exif_jpeg = samples.image_bytes("JPEG", exif=True)
    refused: list[AttachmentRefusedError] = []
    with capture_logs() as entries:
        sniff(text, f"{NAME_MARK}.txt", "text/plain")
        sniff(exif_jpeg, f"{NAME_MARK}.jpg", "image/jpeg")
        for data, name in [
            (samples.pe_executable() + CONTENT_MARK, f"{NAME_MARK}.exe"),
            (samples.image_bytes("PNG"), f"{NAME_MARK}.pdf"),
            (b"#!/bin/sh\n" + CONTENT_MARK, f"{NAME_MARK}.txt"),
            (samples.docm(), f"{NAME_MARK}.docm"),
        ]:
            try:
                sniff(data, name, None)
            except AttachmentRefusedError as error:
                refused.append(error)
        reencode_image(exif_jpeg)
        try:
            reencode_image(b"\x89PNG\r\n\x1a\n" + CONTENT_MARK)
        except AttachmentRefusedError as error:
            refused.append(error)
        await MockScanner().scan(samples.eicar() + CONTENT_MARK)
        await MockScanner().scan(CONTENT_MARK)
        server = await asyncio.start_server(_clamd_chunks, host="127.0.0.1", port=0)
        async with server:
            port = server.sockets[0].getsockname()[1]
            scanner = ClamdScanner(ClamdAddress(host="127.0.0.1", port=port))
            await scanner.scan(samples.eicar() + CONTENT_MARK)

    assert len(refused) == 5
    events = {entry["event"] for entry in entries}
    assert events == {"attachment.refused", "attachment.image_reencoded", "attachment.scanned"}
    lines = [repr(entry) for entry in entries] + [record.getMessage() for record in caplog.records]
    lines += [str(error) for error in refused]
    for line in lines:
        assert NAME_MARK not in line
        assert CONTENT_MARK.decode() not in line
        assert samples.CAMERA not in line
        assert "EICAR-STANDARD" not in line
    assert all(
        set(entry)
        <= {
            "event",
            "log_level",
            "code",
            "reason",
            "size",
            "size_in",
            "size_out",
            "media_type",
            "sha256",
            "scanner",
            "outcome",
            "signature",
            "failure",
            "duration_ms",
        }
        for entry in entries
    )
