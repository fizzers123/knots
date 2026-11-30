import asyncio
import datetime
import hashlib
import json
import ssl
from collections.abc import Iterator
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from vibesoar_connector_sdk.ca_bundle import (
    CA_FILE_ENV,
    configure_connector_ca,
    reset_connector_ca,
)
from vibesoar_worker.health import HealthState, serve_health
from vibesoar_worker.signals import metrics as signal_metrics


async def get(port: int, path: str) -> str:
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    writer.write(f"GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n".encode())
    await writer.drain()
    data = await reader.read()
    writer.close()
    return data.decode()


async def test_healthz_ok_and_readyz_follows_state() -> None:
    state = HealthState()
    server = await serve_health(state, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    async with server:
        assert " 200 " in (await get(port, "/healthz")).splitlines()[0]
        assert " 503 " in (await get(port, "/readyz")).splitlines()[0]
        state.ready = True
        assert " 200 " in (await get(port, "/readyz")).splitlines()[0]
        assert " 404 " in (await get(port, "/other")).splitlines()[0]


async def test_readyz_warns_while_bronze_is_off(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("VIBESOAR_BRONZE_ENABLED", "false")
    state = HealthState(ready=True)
    server = await serve_health(state, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    async with server:
        response = await get(port, "/readyz")
    head, _, body = response.partition("\r\n\r\n")
    assert " 200 " in head.splitlines()[0]
    assert json.loads(body) == {"status": "ok", "warnings": ["bronze_disabled"]}
    monkeypatch.setenv("VIBESOAR_BRONZE_ENABLED", "true")
    assert HealthState().warnings == []


async def test_metrics_serves_the_default_registry() -> None:
    signal_metrics.RECEIVED.labels("sentinel").inc(0)
    server = await serve_health(HealthState(), "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    async with server:
        response = await get(port, "/metrics")
    head, _, body = response.partition("\r\n\r\n")
    assert " 200 " in head.splitlines()[0]
    assert "text/plain" in head
    assert 'vibesoar_signals_received_total{source="sentinel"}' in body


async def test_readyz_names_unavailable_connectors_and_stays_ready() -> None:
    """CG18, CN-021: a connector the process cannot call is a warning, never unready."""
    state = HealthState(ready=True, connectors=lambda: ["connector_unavailable:fortigate"])
    server = await serve_health(state, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    async with server:
        response = await get(port, "/readyz")
    head, _, body = response.partition("\r\n\r\n")
    assert " 200 " in head.splitlines()[0]
    assert json.loads(body)["warnings"] == ["connector_unavailable:fortigate"]


async def test_a_failing_connector_report_never_fails_readiness() -> None:
    def broken() -> list[str]:
        raise RuntimeError("no runtime")

    server = await serve_health(HealthState(ready=True, connectors=broken), "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    async with server:
        response = await get(port, "/readyz")
    assert " 200 " in response.splitlines()[0]


@pytest.fixture
def fresh_ca(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """No connector CA (AN-052) configured, before and after the test."""
    monkeypatch.delenv(CA_FILE_ENV, raising=False)
    reset_connector_ca()
    yield
    reset_connector_ca()


def _ca_der() -> bytes:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Example Privatbank CA (test)")])
    now = datetime.datetime.now(datetime.UTC)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .sign(key, hashes.SHA256())
    )
    return certificate.public_bytes(serialization.Encoding.DER)


async def readyz(state: HealthState) -> tuple[str, dict[str, object]]:
    server = await serve_health(state, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    async with server:
        response = await get(port, "/readyz")
    head, _, body = response.partition("\r\n\r\n")
    answer: dict[str, object] = json.loads(body)
    return head.splitlines()[0], answer


@pytest.mark.usefixtures("fresh_ca")
async def test_readyz_shows_the_connector_ca_fingerprints(tmp_path: Path) -> None:
    der = _ca_der()
    path = tmp_path / "connector-ca.pem"
    path.write_text(ssl.DER_cert_to_PEM_cert(der))
    configure_connector_ca(path)
    line, answer = await readyz(HealthState(ready=True))
    assert " 200 " in line
    assert answer == {
        "status": "ok",
        "connectorCa": [f"sha256:{hashlib.sha256(der).hexdigest()}"],
    }
    assert str(path) not in json.dumps(answer)
    assert "BEGIN" not in json.dumps(answer)


@pytest.mark.usefixtures("fresh_ca")
async def test_readyz_without_a_connector_ca_names_none() -> None:
    configure_connector_ca(None)
    _, answer = await readyz(HealthState(ready=True))
    assert answer == {"status": "ok"}


@pytest.mark.usefixtures("fresh_ca")
async def test_a_connector_ca_file_that_fails_now_is_a_warning_never_unready(
    tmp_path: Path,
) -> None:
    """Deleted, or replaced by something that is no CA bundle, after the start: readiness
    says so with the reason code, keeps the fingerprints still trusted, and stays 200."""
    der = _ca_der()
    path = tmp_path / "connector-ca.pem"
    path.write_text(ssl.DER_cert_to_PEM_cert(der))
    configure_connector_ca(path)
    fingerprint = f"sha256:{hashlib.sha256(der).hexdigest()}"
    path.write_text("# no certificate\n")
    line, answer = await readyz(HealthState(ready=True))
    assert " 200 " in line
    assert answer == {
        "status": "ok",
        "connectorCa": [fingerprint],
        "warnings": ["connector_ca_refused:connector_ca_no_certificate"],
    }
    path.unlink()
    line, answer = await readyz(HealthState(ready=True))
    assert " 200 " in line
    assert answer["warnings"] == ["connector_ca_refused:connector_ca_unreadable"]


@pytest.mark.usefixtures("fresh_ca")
async def test_a_refused_connector_ca_variable_never_crashes_readiness(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A process that never configured the CA reads a bad variable on the probe."""
    monkeypatch.setenv(CA_FILE_ENV, str(tmp_path / "missing.pem"))
    line, answer = await readyz(HealthState(ready=True))
    assert " 200 " in line
    assert answer == {
        "status": "ok",
        "warnings": ["connector_ca_refused:connector_ca_unreadable"],
    }
