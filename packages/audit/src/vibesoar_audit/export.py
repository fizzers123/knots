"""Export as JSON lines or RFC 5424 syslog to stdout, a file or a syslog collector.

Targets:

- ``-``: standard output
- ``file:///path`` or a plain path: a file, overwritten, mode 0600
- ``udp://host:port``: one datagram per record (RFC 5426)
- ``tcp://host:port``: octet-counted frames (RFC 6587)
- ``tls://host:port``: octet-counted frames over TLS (RFC 5425), required outside local
  setups (NFR-09). The CA bundle comes from ``VIBESOAR_AUDIT_TLS_CA_FILE`` or the system.

Plaintext ``udp`` and ``tcp`` are refused for hosts other than loopback unless the caller
passes ``insecure=True`` (``--insecure``).

JSON lines are the canonical hashed body plus ``hash``, so an export can be re-verified
without the database. Syslog messages carry the key fields as structured data and the
same JSON line as the message.
"""

import ipaddress
import os
import socket
import ssl
import sys
from collections.abc import Iterable
from pathlib import Path
from types import TracebackType
from typing import Protocol, Self
from urllib.parse import urlsplit

from vibesoar_audit.chain import ChainedRecord, Outcome, format_timestamp
from vibesoar_audit.checkpoints import Checkpoint
from vibesoar_audit.manifest import Manifest
from vibesoar_contracts.audit import AuditExportFormat

SD_ID = "vibesoar@32473"
"""Structured data ID. 32473 is the private enterprise number reserved for examples."""

FACILITY_LOG_AUDIT = 13
SEVERITY = {Outcome.SUCCESS: 6, Outcome.DENIED: 4, Outcome.FAILURE: 4}
"""Informational for successes, warning for denials and failures."""

NILVALUE = "-"


ExportFormat = AuditExportFormat


def _header_field(value: str | None, max_length: int) -> str:
    """RFC 5424 header fields are printable US-ASCII without spaces."""
    if not value:
        return NILVALUE
    cleaned = "".join(c if 33 <= ord(c) <= 126 else "_" for c in value)
    return cleaned[:max_length]


def _sd_value(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("]", "\\]")


def to_syslog(record: ChainedRecord, *, hostname: str, app_name: str = "vibesoar") -> str:
    """One RFC 5424 message, without transport framing."""
    fields = record.fields
    pri = FACILITY_LOG_AUDIT * 8 + SEVERITY[fields.outcome]
    params = {
        "seq": str(fields.seq),
        "actor": fields.actor_id or "",
        "action": fields.action,
        "resource": fields.resource,
        "outcome": fields.outcome.value,
        "sourceIp": fields.source_ip or "",
        "prevHash": fields.prev_hash,
        "hash": record.hash,
    }
    sd = "[" + SD_ID + "".join(f' {k}="{_sd_value(v)}"' for k, v in params.items()) + "]"
    header = " ".join(
        [
            f"<{pri}>1",
            format_timestamp(fields.at),
            _header_field(hostname, 255),
            _header_field(app_name, 48),
            NILVALUE,
            _header_field(fields.action, 32),
        ]
    )
    return f"{header} {sd} ﻿{record.to_json_line()}"


def checkpoint_to_syslog(
    checkpoint: Checkpoint, *, hostname: str, app_name: str = "vibesoar"
) -> str:
    params = {
        "chainId": checkpoint.chain_id,
        "seq": str(checkpoint.seq),
        "hash": checkpoint.hash,
        "mac": checkpoint.mac,
    }
    sd = "[" + SD_ID + "".join(f' {k}="{_sd_value(v)}"' for k, v in params.items()) + "]"
    header = " ".join(
        [
            f"<{FACILITY_LOG_AUDIT * 8 + 5}>1",
            format_timestamp(checkpoint.at),
            _header_field(hostname, 255),
            _header_field(app_name, 48),
            NILVALUE,
            "audit.checkpoint",
        ]
    )
    return f"{header} {sd} \ufeff{checkpoint.to_json_line()}"


def manifest_to_syslog(manifest: Manifest, *, hostname: str, app_name: str = "vibesoar") -> str:
    """The signed manifest of a filtered export (AN-068) as one RFC 5424 message."""
    params = {
        "chainId": manifest.chain_id,
        "fromSeq": str(manifest.from_seq),
        "throughSeq": str(manifest.through_seq),
        "count": str(manifest.count),
        "digest": manifest.digest,
        "mac": manifest.mac,
    }
    sd = "[" + SD_ID + "".join(f' {k}="{_sd_value(v)}"' for k, v in params.items()) + "]"
    header = " ".join(
        [
            f"<{FACILITY_LOG_AUDIT * 8 + 5}>1",
            format_timestamp(manifest.at),
            _header_field(hostname, 255),
            _header_field(app_name, 48),
            NILVALUE,
            "audit.export_manifest",
        ]
    )
    return f"{header} {sd} \ufeff{manifest.to_json_line()}"


def render_manifest(manifest: Manifest, fmt: ExportFormat, *, hostname: str) -> str:
    if fmt is ExportFormat.JSONL:
        return manifest.to_json_line()
    return manifest_to_syslog(manifest, hostname=hostname)


def render_checkpoint(checkpoint: Checkpoint, fmt: ExportFormat, *, hostname: str) -> str:
    if fmt is ExportFormat.JSONL:
        return checkpoint.to_json_line()
    return checkpoint_to_syslog(checkpoint, hostname=hostname)


def render(record: ChainedRecord, fmt: ExportFormat, *, hostname: str) -> str:
    if fmt is ExportFormat.JSONL:
        return record.to_json_line()
    return to_syslog(record, hostname=hostname)


class Sink(Protocol):
    def send(self, message: str) -> None: ...

    def close(self) -> None: ...


class _StreamSink:
    def __init__(self, path: Path | None) -> None:
        self._file = None
        if path is not None:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            os.fchmod(fd, 0o600)
            self._file = os.fdopen(fd, "w", encoding="utf-8")

    def send(self, message: str) -> None:
        out = self._file if self._file is not None else sys.stdout
        out.write(message + "\n")

    def close(self) -> None:
        if self._file is not None:
            self._file.close()
        else:
            sys.stdout.flush()


class _UdpSink:
    def __init__(self, host: str, port: int) -> None:
        self._address = (host, port)
        self._socket = socket.socket(
            socket.AF_INET6 if ":" in host else socket.AF_INET, socket.SOCK_DGRAM
        )

    def send(self, message: str) -> None:
        self._socket.sendto(message.encode("utf-8"), self._address)

    def close(self) -> None:
        self._socket.close()


class _StreamSocketSink:
    """Octet counting: ``<length> <message>`` (RFC 6587 section 3.4.1, RFC 5425)."""

    def __init__(self, host: str, port: int, tls_context: ssl.SSLContext | None) -> None:
        raw = socket.create_connection((host, port), timeout=10)
        self._socket: socket.socket = (
            tls_context.wrap_socket(raw, server_hostname=host) if tls_context else raw
        )

    def send(self, message: str) -> None:
        data = message.encode("utf-8")
        self._socket.sendall(str(len(data)).encode("ascii") + b" " + data)

    def close(self) -> None:
        self._socket.close()


class TargetError(ValueError):
    pass


def _is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def open_sink(target: str, *, tls_ca_file: str | None = None, insecure: bool = False) -> Sink:
    if target == "-":
        return _StreamSink(None)
    parts = urlsplit(target)
    if parts.scheme in ("", "file"):
        return _StreamSink(Path(parts.path if parts.scheme else target))
    if parts.scheme not in ("udp", "tcp", "tls"):
        msg = f"unsupported export target scheme {parts.scheme!r}"
        raise TargetError(msg)
    if not parts.hostname or parts.port is None:
        msg = "syslog targets need host and port, for example tls://siem.example:6514"
        raise TargetError(msg)
    if parts.scheme in ("udp", "tcp") and not insecure and not _is_loopback(parts.hostname):
        msg = f"plaintext {parts.scheme} to {parts.hostname} refused; use tls:// (or --insecure)"
        raise TargetError(msg)
    if parts.scheme == "udp":
        return _UdpSink(parts.hostname, parts.port)
    context = ssl.create_default_context(cafile=tls_ca_file) if parts.scheme == "tls" else None
    return _StreamSocketSink(parts.hostname, parts.port, context)


class Exporter:
    """Context manager that renders records and sends them to one target."""

    def __init__(self, sink: Sink, fmt: ExportFormat, *, hostname: str) -> None:
        self._sink = sink
        self._fmt = fmt
        self._hostname = hostname
        self.count = 0
        self.last: ChainedRecord | None = None

    def __enter__(self) -> Self:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self._sink.close()

    def write(self, records: Iterable[ChainedRecord]) -> int:
        for record in records:
            self._sink.send(render(record, self._fmt, hostname=self._hostname))
            self.count += 1
            self.last = record
        return self.count

    def write_checkpoint(self, checkpoint: Checkpoint) -> None:
        self._sink.send(render_checkpoint(checkpoint, self._fmt, hostname=self._hostname))

    def write_manifest(self, manifest: Manifest) -> None:
        self._sink.send(render_manifest(manifest, self._fmt, hostname=self._hostname))
