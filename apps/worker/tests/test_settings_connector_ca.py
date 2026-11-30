"""AN-037: the worker reads ``VIBESOAR_CONNECTOR_CA_FILE`` at start and refuses a bad file."""

import datetime
from collections.abc import Iterator
from pathlib import Path

import pytest
import structlog
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from vibesoar_connector_sdk.ca_bundle import (
    CA_FILE_ENV,
    ConnectorCaFileError,
    ConnectorCaRefusal,
    connector_ca,
    reset_connector_ca,
)
from vibesoar_worker import __main__ as worker_main
from vibesoar_worker.settings import Settings


def _ca_pem() -> bytes:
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
    return certificate.public_bytes(serialization.Encoding.PEM)


@pytest.fixture(autouse=True)
def _fresh(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.delenv(CA_FILE_ENV, raising=False)
    reset_connector_ca()
    yield
    reset_connector_ca()


def test_without_the_setting_nothing_is_configured() -> None:
    assert Settings().connector_ca_file is None
    assert connector_ca() is None


def test_an_empty_setting_is_unset(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(CA_FILE_ENV, "")
    assert Settings().connector_ca_file is None
    assert connector_ca() is None


def test_the_ca_file_is_loaded_at_start_and_logged_by_fingerprint(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "connector-ca.pem"
    path.write_bytes(_ca_pem())
    monkeypatch.setenv(CA_FILE_ENV, str(path))
    with structlog.testing.capture_logs() as logs:
        Settings()
    bundle = connector_ca()
    assert bundle is not None
    [entry] = [e for e in logs if e["event"] == "connector CA file loaded"]
    assert entry["fingerprints"] == list(bundle.fingerprints)
    assert str(path) not in repr(entry)


async def test_a_refused_file_refuses_the_start(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``python -m vibesoar_worker``: the settings come first, before the health server
    and the queue, so nothing starts with a refused CA file."""
    path = tmp_path / "connector-ca.pem"
    path.write_text("# no certificate\n")
    monkeypatch.setenv(CA_FILE_ENV, str(path))

    async def never(*args: object, **kwargs: object) -> None:
        pytest.fail("the health server started with a refused CA file")

    monkeypatch.setattr(worker_main, "serve_health", never)
    with pytest.raises(ConnectorCaFileError) as caught:
        await worker_main.run()
    assert caught.value.reason is ConnectorCaRefusal.NO_CERTIFICATE
    assert str(path) not in str(caught.value)
