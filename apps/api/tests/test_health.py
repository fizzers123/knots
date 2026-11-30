import datetime
import hashlib
import ssl
from collections.abc import Iterator
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from fastapi.testclient import TestClient

from vibesoar_api.main import create_app
from vibesoar_connector_sdk.ca_bundle import (
    CA_FILE_ENV,
    configure_connector_ca,
    reset_connector_ca,
)


def test_healthz_returns_ok() -> None:
    response = TestClient(create_app()).get("/healthz")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"


def test_readyz_returns_ok() -> None:
    response = TestClient(create_app()).get("/readyz")
    assert response.status_code == 200


@pytest.fixture
def fresh_ca(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """No connector CA configured (AN-052), and none cached before or after the test."""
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


def _fingerprint(der: bytes) -> str:
    return f"sha256:{hashlib.sha256(der).hexdigest()}"


@pytest.mark.usefixtures("fresh_ca")
def test_readyz_shows_the_connector_ca_fingerprints(tmp_path: Path) -> None:
    first, second = _ca_der(), _ca_der()
    path = tmp_path / "connector-ca.pem"
    path.write_text(ssl.DER_cert_to_PEM_cert(first) + ssl.DER_cert_to_PEM_cert(second))
    configure_connector_ca(path)
    response = TestClient(create_app()).get("/readyz")
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ok"
    assert body["checks"]["connectorCa"] == f"{_fingerprint(first)},{_fingerprint(second)}"
    assert str(path) not in response.text
    assert "BEGIN" not in response.text


@pytest.mark.usefixtures("fresh_ca")
def test_readyz_without_a_connector_ca_names_none() -> None:
    configure_connector_ca(None)
    response = TestClient(create_app()).get("/readyz")
    assert response.status_code == 200
    assert "connectorCa" not in response.json()["checks"]


@pytest.mark.usefixtures("fresh_ca")
def test_a_connector_ca_file_that_fails_now_degrades_never_unready(tmp_path: Path) -> None:
    """The file deleted or replaced after the start: degraded with the reason code, 200
    (NFR-12); the transports keep the bundle checked at start."""
    path = tmp_path / "connector-ca.pem"
    path.write_text(ssl.DER_cert_to_PEM_cert(_ca_der()))
    configure_connector_ca(path)
    client = TestClient(create_app())
    path.write_text("# no certificate\n")
    response = client.get("/readyz")
    assert response.status_code == 200
    assert response.json()["status"] == "degraded"
    assert response.json()["checks"]["connectorCa"] == "refused:connector_ca_no_certificate"
    path.unlink()
    response = client.get("/readyz")
    assert response.status_code == 200
    assert response.json()["checks"]["connectorCa"] == "refused:connector_ca_unreadable"
    assert str(path) not in response.text


@pytest.mark.usefixtures("fresh_ca")
def test_a_refused_connector_ca_variable_never_crashes_readiness(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An API started without its settings (never configured) reads a bad variable."""
    monkeypatch.setenv(CA_FILE_ENV, str(tmp_path / "missing.pem"))
    response = TestClient(create_app()).get("/readyz")
    assert response.status_code == 200
    assert response.json()["status"] == "degraded"
    assert response.json()["checks"]["connectorCa"] == "refused:connector_ca_unreadable"
