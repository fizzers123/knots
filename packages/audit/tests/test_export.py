"""JSON lines and RFC 5424 syslog rendering, and export targets."""

import re
import socket
import threading
from datetime import UTC, datetime
from pathlib import Path

import pytest

from vibesoar_audit.chain import ChainedRecord, ChainFields, Outcome, genesis_hash
from vibesoar_audit.checkpoints import sign
from vibesoar_audit.export import (
    Exporter,
    ExportFormat,
    TargetError,
    open_sink,
    render,
    render_checkpoint,
    to_syslog,
)

SYSLOG = re.compile(
    r"^<(?P<pri>\d+)>1 (?P<ts>\S+) (?P<host>\S+) vibesoar - (?P<msgid>\S+) "
    r"\[vibesoar@32473 (?P<sd>.*)\] ﻿(?P<msg>\{.*\})$"
)


def record(
    *, outcome: Outcome = Outcome.SUCCESS, action: str = "ticket.read", seq: int = 1
) -> ChainedRecord:
    fields = ChainFields(
        seq=seq,
        at=datetime(2026, 10, 29, 8, 0, tzinfo=UTC),
        actor_id="auditor1",
        action=action,
        resource='ticket:SEC-INC-48213 "x"]',
        outcome=outcome,
        source_ip="198.51.100.9",
        details={},
        prev_hash=genesis_hash("test-chain"),
    )
    return ChainedRecord(fields, fields.compute_hash())


def test_syslog_message_follows_rfc5424() -> None:
    rec = record()
    match = SYSLOG.match(to_syslog(rec, hostname="vs-api-1"))
    assert match is not None
    assert match["pri"] == str(13 * 8 + 6)
    assert match["ts"] == "2026-10-29T08:00:00.000000Z"
    assert match["host"] == "vs-api-1"
    assert match["msgid"] == "ticket.read"
    assert f'hash="{rec.hash}"' in match["sd"]
    assert match["msg"] == rec.to_json_line()


@pytest.mark.parametrize("outcome", [Outcome.DENIED, Outcome.FAILURE])
def test_denials_and_failures_are_warnings(outcome: Outcome) -> None:
    assert to_syslog(record(outcome=outcome), hostname="h").startswith(f"<{13 * 8 + 4}>1 ")


def test_structured_data_values_are_escaped() -> None:
    message = to_syslog(record(), hostname="h")
    assert 'resource="ticket:SEC-INC-48213 \\"x\\"\\]"' in message


def test_header_fields_are_printable_ascii_and_bounded() -> None:
    message = to_syslog(record(action="a b\tc" + "x" * 40), hostname="host name")
    header = message.split(" [", 1)[0].split(" ")
    assert header[2] == "host_name"
    assert header[5] == "a_b_c" + "x" * 27
    assert len(header[5]) == 32


def test_jsonl_render_is_the_canonical_line() -> None:
    rec = record()
    assert render(rec, ExportFormat.JSONL, hostname="h") == rec.to_json_line()


def test_file_target(tmp_path: Path) -> None:
    target = tmp_path / "audit.jsonl"
    with Exporter(open_sink(str(target)), ExportFormat.JSONL, hostname="h") as out:
        out.write([record(seq=1), record(seq=2)])
    assert out.count == 2
    assert len(target.read_text().splitlines()) == 2
    assert target.stat().st_mode & 0o777 == 0o600


def test_existing_file_target_is_made_private(tmp_path: Path) -> None:
    target = tmp_path / "audit.jsonl"
    target.write_text("old\n")
    target.chmod(0o644)
    with Exporter(open_sink(str(target)), ExportFormat.JSONL, hostname="h") as out:
        out.write([record()])
    assert target.stat().st_mode & 0o777 == 0o600
    assert "old" not in target.read_text()


@pytest.mark.parametrize("scheme", ["udp", "tcp"])
@pytest.mark.parametrize("host", ["siem.example", "192.0.2.10", "[2001:db8::10]"])
def test_plaintext_to_remote_hosts_is_refused(scheme: str, host: str) -> None:
    with pytest.raises(TargetError, match="plaintext"):
        open_sink(f"{scheme}://{host}:514")


def test_insecure_allows_plaintext_udp() -> None:
    sink = open_sink("udp://192.0.2.10:514", insecure=True)
    sink.close()


def test_checkpoints_are_rendered_for_the_siem() -> None:
    cp = sign(
        b"k" * 32,
        chain_id="test-chain",
        seq=7,
        hash_="a" * 64,
        at=datetime(2026, 10, 29, tzinfo=UTC),
    )
    assert render_checkpoint(cp, ExportFormat.JSONL, hostname="h") == cp.to_json_line()
    message = render_checkpoint(cp, ExportFormat.SYSLOG, hostname="h")
    assert message.startswith("<109>1 2026-10-29T00:00:00.000000Z h vibesoar - audit.checkpoint [")
    assert f'mac="{cp.mac}"' in message


def test_stdout_target(capsys: pytest.CaptureFixture[str]) -> None:
    with Exporter(open_sink("-"), ExportFormat.JSONL, hostname="h") as out:
        out.write([record()])
    assert capsys.readouterr().out == record().to_json_line() + "\n"


def test_udp_target_sends_one_datagram_per_record() -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as server:
        server.bind(("127.0.0.1", 0))
        server.settimeout(5)
        port = server.getsockname()[1]
        with Exporter(open_sink(f"udp://127.0.0.1:{port}"), ExportFormat.SYSLOG, hostname="h") as o:
            o.write([record(seq=1), record(seq=2)])
        first = server.recv(65535).decode()
        second = server.recv(65535).decode()
    assert SYSLOG.match(first)
    assert SYSLOG.match(second)


def test_tcp_target_uses_octet_counting() -> None:
    received = bytearray()
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        server.settimeout(5)
        port = server.getsockname()[1]

        def accept() -> None:
            conn, _ = server.accept()
            with conn:
                while chunk := conn.recv(65535):
                    received.extend(chunk)

        thread = threading.Thread(target=accept)
        thread.start()
        with Exporter(open_sink(f"tcp://127.0.0.1:{port}"), ExportFormat.SYSLOG, hostname="h") as o:
            o.write([record(seq=1), record(seq=2)])
        thread.join(5)

    data = bytes(received)
    messages: list[str] = []
    while data:
        length, _, rest = data.partition(b" ")
        size = int(length)
        messages.append(rest[:size].decode())
        data = rest[size:]
    assert len(messages) == 2
    assert all(SYSLOG.match(m) for m in messages)


@pytest.mark.parametrize(
    "target", ["http://siem.example:514", "udp://siem.example", "tcp://:514", "tls://"]
)
def test_invalid_targets_are_rejected(target: str) -> None:
    with pytest.raises(TargetError):
        open_sink(target)
