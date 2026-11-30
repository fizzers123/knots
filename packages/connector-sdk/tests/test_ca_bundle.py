"""The connector CA file (AN-037): trust in addition to certifi, checked at start, fail closed.

Every CA and server certificate is generated here (``cryptography``, already in the lock as
Authlib's dependency); the TLS servers listen on 127.0.0.1 only. No network.
"""

import asyncio
import datetime
import hashlib
import json
import ssl
from collections.abc import AsyncIterator, Iterator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from pathlib import Path

import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from vibesoar_connector_sdk import ConnectorUnavailableError, DevFileSecretsProvider
from vibesoar_connector_sdk.broker.egress import EgressPolicy
from vibesoar_connector_sdk.ca_bundle import (
    CA_FILE_ENV,
    CHILD_CA_NAME,
    MAX_CA_FILE_BYTES,
    ConnectorCaFileError,
    ConnectorCaReadiness,
    ConnectorCaRefusal,
    configure_connector_ca,
    connector_ca,
    connector_ca_readiness,
    load_ca_file,
    reset_connector_ca,
    write_child_ca,
)
from vibesoar_connector_sdk.http import (
    HttpPolicy,
    HttpTransport,
    PinnedTransport,
    connector_ssl_context,
)

PRODUCT = "cti.knots-test.example"
"""The internal product's name: a ``.example`` name, resolved to 127.0.0.1 by a fake."""
OTHER = "other.knots-test.example"
REF = "taxii-cti/api-token"
NOW = datetime.datetime.now(datetime.UTC)
DAY = datetime.timedelta(days=1)


@dataclass(frozen=True)
class Issued:
    certificate: x509.Certificate
    key: ec.EllipticCurvePrivateKey

    @property
    def pem(self) -> bytes:
        return self.certificate.public_bytes(serialization.Encoding.PEM)

    @property
    def key_pem(self) -> bytes:
        return self.key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )

    @property
    def fingerprint(self) -> str:
        der = self.certificate.public_bytes(serialization.Encoding.DER)
        return f"sha256:{hashlib.sha256(der).hexdigest()}"


def _name(common: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common)])


def make_ca(
    common: str = "Example Privatbank Internal CA (test)",
    *,
    not_before: datetime.datetime = NOW - DAY,
    not_after: datetime.datetime = NOW + 30 * DAY,
) -> Issued:
    key = ec.generate_private_key(ec.SECP256R1())
    certificate = (
        x509.CertificateBuilder()
        .subject_name(_name(common))
        .issuer_name(_name(common))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=False,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .sign(key, hashes.SHA256())
    )
    return Issued(certificate, key)


def make_server(issuer: Issued, *names: str) -> Issued:
    """A leaf (``CA:FALSE``) for ``names``, signed by ``issuer``."""
    key = ec.generate_private_key(ec.SECP256R1())
    certificate = (
        x509.CertificateBuilder()
        .subject_name(_name(names[0]))
        .issuer_name(issuer.certificate.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(NOW - DAY)
        .not_valid_after(NOW + 30 * DAY)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName(n) for n in names]), critical=False
        )
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer.key.public_key()),
            critical=False,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .sign(issuer.key, hashes.SHA256())
    )
    return Issued(certificate, key)


@pytest.fixture(autouse=True)
def _fresh_trust(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Every test starts with nothing configured and leaves nothing behind."""
    monkeypatch.delenv(CA_FILE_ENV, raising=False)
    reset_connector_ca()
    yield
    reset_connector_ca()


@pytest.fixture(scope="module")
def internal_ca() -> Issued:
    return make_ca()


@pytest.fixture(scope="module")
def product_cert(internal_ca: Issued) -> Issued:
    return make_server(internal_ca, PRODUCT)


@pytest.fixture
def ca_file(tmp_path: Path, internal_ca: Issued) -> Path:
    path = tmp_path / "connector-ca.pem"
    path.write_bytes(b"# The bank's internal CA (test)\n" + internal_ca.pem)
    return path


@pytest.fixture
def provider(tmp_path: Path) -> DevFileSecretsProvider:
    path = tmp_path / "secrets.json"
    path.write_text(json.dumps({REF: "tok-" + "y" * 28}))
    return DevFileSecretsProvider(path)


@asynccontextmanager
async def tls_server(tmp_path: Path, leaf: Issued, *chain: Issued) -> AsyncIterator[int]:
    """Answers every request with ``{"ok": true}``; yields its port."""
    cert = tmp_path / f"server-{leaf.certificate.serial_number}.pem"
    key = tmp_path / f"server-{leaf.certificate.serial_number}.key"
    cert.write_bytes(leaf.pem + b"".join(c.pem for c in chain))
    key.write_bytes(leaf.key_pem)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)

    the_client_refused_the_certificate = (
        ssl.SSLError,
        ConnectionError,
        asyncio.IncompleteReadError,
    )

    async def answer(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            await reader.readuntil(b"\r\n\r\n")
            body = b'{"ok": true}'
            writer.write(
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                + f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode()
                + body
            )
            await writer.drain()
        except the_client_refused_the_certificate:
            pass
        finally:
            writer.close()

    server = await asyncio.start_server(answer, "127.0.0.1", 0, ssl=context)
    port = int(server.sockets[0].getsockname()[1])
    async with server:
        yield port


async def resolve_to_loopback(host: str, port: int) -> list[str]:
    return ["127.0.0.1"]


EGRESS = EgressPolicy([PRODUCT, OTHER, "localhost", "127.0.0.0/8"])
"""The test's allowlist: the product's names, and loopback only because the server is local."""
NO_RETRY = HttpPolicy(max_retries=0)


def product(provider: DevFileSecretsProvider, port: int, host: str = PRODUCT) -> HttpTransport:
    """The broker's way: egress-checked, pinned to the resolved address (CG2)."""
    return HttpTransport(
        f"https://{host}:{port}",
        provider,
        service="taxii-cti",
        policy=NO_RETRY,
        egress=EGRESS,
        resolver=resolve_to_loopback,
    )


async def handshake_error(port: int, host: str = PRODUCT) -> ssl.SSLCertVerificationError:
    """The certificate error of a pinned client, to name the reason."""
    transport = PinnedTransport(EGRESS, service="taxii-cti", resolver=resolve_to_loopback)
    async with httpx.AsyncClient(transport=transport, trust_env=False) as client:
        with pytest.raises(httpx.ConnectError) as caught:
            await client.get(f"https://{host}:{port}/")
    cause: BaseException | None = caught.value
    while cause is not None and not isinstance(cause, ssl.SSLCertVerificationError):
        cause = cause.__cause__ or cause.__context__
    assert isinstance(cause, ssl.SSLCertVerificationError)
    return cause


async def test_the_ca_file_lets_a_transport_reach_the_internal_product(
    tmp_path: Path, ca_file: Path, product_cert: Issued, provider: DevFileSecretsProvider
) -> None:
    async with tls_server(tmp_path, product_cert) as port:
        configure_connector_ca(ca_file)
        http = product(provider, port)
        try:
            assert await http.request("GET", "/taxii2/", token_ref=REF) == {"ok": True}
        finally:
            await http.aclose()


async def test_without_the_ca_file_the_same_server_is_refused(
    tmp_path: Path, product_cert: Issued, provider: DevFileSecretsProvider
) -> None:
    async with tls_server(tmp_path, product_cert) as port:
        configure_connector_ca(None)
        http = product(provider, port)
        try:
            with pytest.raises(ConnectorUnavailableError):
                await http.request("GET", "/taxii2/", token_ref=REF)
        finally:
            await http.aclose()
        error = await handshake_error(port)
        assert error.verify_message == "unable to get local issuer certificate"


async def test_the_unpinned_transport_trusts_the_ca_file_too(
    tmp_path: Path, ca_file: Path, internal_ca: Issued, provider: DevFileSecretsProvider
) -> None:
    """Without ``egress`` (today's code connectors) httpx's own transport gets the same
    trust: with the file it reaches the server, without it it does not."""
    leaf = make_server(internal_ca, "localhost")
    async with tls_server(tmp_path, leaf) as port:
        for configured, reaches in ((None, False), (ca_file, True)):
            configure_connector_ca(configured)
            http = HttpTransport(
                f"https://localhost:{port}", provider, service="product", policy=NO_RETRY
            )
            try:
                if reaches:
                    assert await http.request("GET", "/", token_ref=REF) == {"ok": True}
                else:
                    with pytest.raises(ConnectorUnavailableError):
                        await http.request("GET", "/", token_ref=REF)
            finally:
                await http.aclose()


async def test_a_ca_outside_the_file_and_certifi_is_refused(
    tmp_path: Path, ca_file: Path, provider: DevFileSecretsProvider
) -> None:
    """A public-looking CA that is neither in the file nor in certifi's bundle."""
    lookalike = make_ca("DigiCert Global Root G2")
    leaf = make_server(lookalike, PRODUCT)
    async with tls_server(tmp_path, leaf) as port:
        configure_connector_ca(ca_file)
        http = product(provider, port)
        try:
            with pytest.raises(ConnectorUnavailableError):
                await http.request("GET", "/taxii2/", token_ref=REF)
        finally:
            await http.aclose()
        error = await handshake_error(port)
        assert error.verify_message == "unable to get local issuer certificate"


async def test_a_wrong_hostname_is_refused_with_the_ca_file_set(
    tmp_path: Path, ca_file: Path, product_cert: Issued, provider: DevFileSecretsProvider
) -> None:
    """The certificate names ``cti.``; the transport asks for ``other.`` on the same address."""
    async with tls_server(tmp_path, product_cert) as port:
        configure_connector_ca(ca_file)
        http = product(provider, port, host=OTHER)
        try:
            with pytest.raises(ConnectorUnavailableError):
                await http.request("GET", "/taxii2/", token_ref=REF)
        finally:
            await http.aclose()
        error = await handshake_error(port, host=OTHER)
        assert error.verify_message is not None
        assert "Hostname mismatch" in error.verify_message


async def test_ssl_cert_file_and_requests_ca_bundle_change_nothing(
    tmp_path: Path,
    ca_file: Path,
    product_cert: Issued,
    provider: DevFileSecretsProvider,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The environment's CA settings point at the internal CA: still refused without the
    connector CA file. And pointing them at an empty bundle does not take certifi or the
    connector CA file away."""
    for name in ("SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE"):
        monkeypatch.setenv(name, str(ca_file))
    monkeypatch.setenv("SSL_CERT_DIR", str(tmp_path))
    async with tls_server(tmp_path, product_cert) as port:
        configure_connector_ca(None)
        http = product(provider, port)
        try:
            with pytest.raises(ConnectorUnavailableError):
                await http.request("GET", "/taxii2/", token_ref=REF)
        finally:
            await http.aclose()
        empty = tmp_path / "empty.pem"
        empty.write_text("")
        for name in ("SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE"):
            monkeypatch.setenv(name, str(empty))
        configure_connector_ca(ca_file)
        http = product(provider, port)
        try:
            assert await http.request("GET", "/taxii2/", token_ref=REF) == {"ok": True}
        finally:
            await http.aclose()


def test_the_ca_file_adds_to_certifi_and_keeps_the_checks(ca_file: Path) -> None:
    plain = connector_ssl_context()
    configure_connector_ca(ca_file)
    widened = connector_ssl_context()
    assert widened.cert_store_stats()["x509_ca"] == plain.cert_store_stats()["x509_ca"] + 1
    for context in (plain, widened):
        assert context.check_hostname is True
        assert context.verify_mode is ssl.CERT_REQUIRED
        assert context.minimum_version >= ssl.TLSVersion.TLSv1_2


def test_the_bundle_names_fingerprints_never_its_content(
    ca_file: Path, internal_ca: Issued
) -> None:
    bundle = configure_connector_ca(ca_file)
    assert bundle is not None
    assert bundle.fingerprints == (internal_ca.fingerprint,)
    assert repr(bundle) == f"ConnectorCaBundle(fingerprints={[internal_ca.fingerprint]!r})"
    assert str(ca_file) not in repr(bundle)
    assert connector_ca() is bundle


def test_several_cas_and_duplicates(tmp_path: Path, internal_ca: Issued) -> None:
    second = make_ca("Example Privatbank Issuing CA 2 (test)")
    path = tmp_path / "bundle.pem"
    path.write_bytes(internal_ca.pem + second.pem + internal_ca.pem)
    bundle = load_ca_file(path)
    assert bundle.fingerprints == (internal_ca.fingerprint, second.fingerprint)


def test_without_configuration_the_variable_is_read_with_the_same_checks(
    tmp_path: Path, ca_file: Path, internal_ca: Issued, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A process that never configured it (a CLI) still honours the variable, fail closed."""
    assert connector_ca() is None
    reset_connector_ca()
    monkeypatch.setenv(CA_FILE_ENV, str(ca_file))
    bundle = connector_ca()
    assert bundle is not None
    assert bundle.fingerprints == (internal_ca.fingerprint,)
    reset_connector_ca()
    monkeypatch.setenv(CA_FILE_ENV, str(tmp_path / "missing.pem"))
    with pytest.raises(ConnectorCaFileError) as caught:
        connector_ssl_context()
    assert caught.value.reason is ConnectorCaRefusal.UNREADABLE


def _refused(path: Path) -> ConnectorCaRefusal:
    with pytest.raises(ConnectorCaFileError) as caught:
        configure_connector_ca(path)
    message = str(caught.value)
    assert message == f"{CA_FILE_ENV} refused: {caught.value.reason.value}"
    assert str(path) not in message
    return caught.value.reason


def test_an_unreadable_file_refuses_the_start(tmp_path: Path) -> None:
    assert _refused(tmp_path / "missing.pem") is ConnectorCaRefusal.UNREADABLE
    a_directory = tmp_path
    assert _refused(a_directory) is ConnectorCaRefusal.UNREADABLE


def test_a_file_without_a_certificate_refuses_the_start(tmp_path: Path) -> None:
    for name, text in (("empty.pem", b""), ("comment.pem", b"# nothing here\n")):
        path = tmp_path / name
        path.write_bytes(text)
        assert _refused(path) is ConnectorCaRefusal.NO_CERTIFICATE


def test_a_private_key_in_the_file_refuses_the_start(tmp_path: Path, internal_ca: Issued) -> None:
    for name, text in (
        ("ca-and-key.pem", internal_ca.pem + internal_ca.key_pem),
        ("key-only.pem", internal_ca.key_pem),
        (
            "ec-key.pem",
            internal_ca.key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.TraditionalOpenSSL,
                serialization.NoEncryption(),
            ),
        ),
    ):
        path = tmp_path / name
        path.write_bytes(text)
        assert _refused(path) is ConnectorCaRefusal.PRIVATE_KEY


def test_a_certificate_that_is_not_a_ca_refuses_the_start(
    tmp_path: Path, internal_ca: Issued, product_cert: Issued
) -> None:
    """The server's own certificate (``CA:FALSE``) instead of, or next to, the CA."""
    for name, text in (
        ("leaf.pem", product_cert.pem),
        ("ca-and-leaf.pem", internal_ca.pem + product_cert.pem),
    ):
        path = tmp_path / name
        path.write_bytes(text)
        assert _refused(path) is ConnectorCaRefusal.NOT_A_CA


def test_a_malformed_file_refuses_the_start(tmp_path: Path, internal_ca: Issued) -> None:
    body = internal_ca.pem.decode().splitlines()
    body_without_the_end_line = body[:-1]
    cases = {
        "truncated.pem": "\n".join(body_without_the_end_line),
        "garbage.pem": "-----BEGIN CERTIFICATE-----\nbm90IGEgY2VydGlmaWNhdGU=\n"
        "-----END CERTIFICATE-----\n",
        "crl.pem": internal_ca.pem.decode()
        + "-----BEGIN X509 CRL-----\nAAAA\n-----END X509 CRL-----\n",
        "der.crt": internal_ca.certificate.public_bytes(serialization.Encoding.DER).hex(),
    }
    for name, text in cases.items():
        path = tmp_path / name
        path.write_text(text)
        reason = _refused(path)
        expected = (
            ConnectorCaRefusal.NO_CERTIFICATE if name == "der.crt" else ConnectorCaRefusal.MALFORMED
        )
        assert reason is expected, name


def test_an_expired_or_future_ca_refuses_the_start(tmp_path: Path) -> None:
    for name, ca in (
        ("expired.pem", make_ca(not_before=NOW - 30 * DAY, not_after=NOW - DAY)),
        ("future.pem", make_ca(not_before=NOW + DAY, not_after=NOW + 30 * DAY)),
    ):
        path = tmp_path / name
        path.write_bytes(ca.pem)
        assert _refused(path) is ConnectorCaRefusal.NOT_VALID_NOW


def test_a_file_too_large_refuses_the_start(tmp_path: Path, internal_ca: Issued) -> None:
    path = tmp_path / "huge.pem"
    path.write_bytes(internal_ca.pem + b"#" * MAX_CA_FILE_BYTES)
    assert _refused(path) is ConnectorCaRefusal.TOO_LARGE


def test_a_refused_file_changes_nothing_configured(
    tmp_path: Path, ca_file: Path, internal_ca: Issued
) -> None:
    """The file is checked completely before anything is configured: a refusal neither
    installs part of a file nor drops to certifi only."""
    configure_connector_ca(ca_file)
    with pytest.raises(ConnectorCaFileError):
        configure_connector_ca(tmp_path / "missing.pem")
    bundle = connector_ca()
    assert bundle is not None
    assert bundle.fingerprints == (internal_ca.fingerprint,)


def test_without_a_ca_a_child_gets_no_setting_and_no_file(tmp_path: Path) -> None:
    configure_connector_ca(None)
    assert write_child_ca(tmp_path) == {}
    assert list(tmp_path.iterdir()) == []


def test_a_child_gets_a_copy_of_the_checked_certificates_only(
    tmp_path: Path, ca_file: Path, internal_ca: Issued
) -> None:
    """The copy holds the checked certificates (no comment, nothing else) and passes the
    same checks; it names the child's directory, never the parent's file."""
    second = make_ca("Example Privatbank Issuing CA 2 (test)")
    ca_file.write_bytes(ca_file.read_bytes() + b"# the second one\n" + second.pem)
    configure_connector_ca(ca_file)
    private = tmp_path / "child"
    private.mkdir(mode=0o700)
    env = write_child_ca(private)
    copy = private / CHILD_CA_NAME
    assert env == {CA_FILE_ENV: str(copy)}
    assert copy.read_bytes() == internal_ca.pem + second.pem
    assert copy.stat().st_mode & 0o777 == 0o600
    assert load_ca_file(copy).fingerprints == (internal_ca.fingerprint, second.fingerprint)


def test_the_copy_is_the_checked_set_not_the_file_on_disk(
    tmp_path: Path, ca_file: Path, internal_ca: Issued
) -> None:
    configure_connector_ca(ca_file)
    ca_file.write_bytes(make_ca("Unchecked CA (test)").pem)
    private = tmp_path / "child"
    private.mkdir()
    write_child_ca(private)
    assert load_ca_file(private / CHILD_CA_NAME).fingerprints == (internal_ca.fingerprint,)


def test_the_copy_never_writes_through_a_file_already_there(tmp_path: Path, ca_file: Path) -> None:
    configure_connector_ca(ca_file)
    private = tmp_path / "child"
    private.mkdir()
    target = tmp_path / "elsewhere.pem"
    (private / CHILD_CA_NAME).symlink_to(target)
    with pytest.raises(FileExistsError):
        write_child_ca(private)
    assert not target.exists()


def test_a_refused_setting_starts_no_child(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A process that never configured the CA and reads a bad variable now: the caller
    gets the refusal and must not start the child; nothing is written."""
    bad = tmp_path / "bad.pem"
    bad.write_text("# no certificate\n")
    monkeypatch.setenv(CA_FILE_ENV, str(bad))
    private = tmp_path / "child"
    private.mkdir()
    with pytest.raises(ConnectorCaFileError) as caught:
        write_child_ca(private)
    assert caught.value.reason is ConnectorCaRefusal.NO_CERTIFICATE
    assert list(private.iterdir()) == []


def test_readiness_without_a_ca_file(monkeypatch: pytest.MonkeyPatch) -> None:
    assert connector_ca_readiness() == ConnectorCaReadiness(configured=False, fingerprints=())
    configure_connector_ca(None)
    assert connector_ca_readiness() == ConnectorCaReadiness(configured=False, fingerprints=())


def test_readiness_names_the_fingerprints_never_the_path(
    ca_file: Path, internal_ca: Issued
) -> None:
    configure_connector_ca(ca_file)
    readiness = connector_ca_readiness()
    assert readiness == ConnectorCaReadiness(
        configured=True, fingerprints=(internal_ca.fingerprint,)
    )
    assert str(ca_file) not in repr(readiness)


def test_readiness_says_when_the_file_fails_its_checks_now(
    tmp_path: Path, ca_file: Path, internal_ca: Issued
) -> None:
    """After the start: the file deleted, replaced by something that is no CA bundle, or
    its CA expired. Readiness names the reason and keeps the fingerprints still trusted;
    it never raises."""
    configure_connector_ca(ca_file)
    trusted = (internal_ca.fingerprint,)
    later = (NOW + 60 * DAY).timestamp()
    assert connector_ca_readiness(now=later) == ConnectorCaReadiness(
        configured=True, fingerprints=trusted, refusal=ConnectorCaRefusal.NOT_VALID_NOW
    )
    ca_file.write_text("-----BEGIN CERTIFICATE-----\nbm90IGEgY2VydA==\n-----END CERTIFICATE-----\n")
    assert connector_ca_readiness().refusal is ConnectorCaRefusal.MALFORMED
    ca_file.write_bytes(internal_ca.key_pem)
    assert connector_ca_readiness().refusal is ConnectorCaRefusal.PRIVATE_KEY
    ca_file.unlink()
    readiness = connector_ca_readiness()
    assert readiness == ConnectorCaReadiness(
        configured=True, fingerprints=trusted, refusal=ConnectorCaRefusal.UNREADABLE
    )
    the_transports_checked_bundle = connector_ca()
    assert the_transports_checked_bundle is not None


def test_readiness_of_a_refused_variable_never_raises(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A process that never configured the CA and reads a bad variable (a CLI, or an API
    started without its settings)."""
    monkeypatch.setenv(CA_FILE_ENV, str(tmp_path / "missing.pem"))
    assert connector_ca_readiness() == ConnectorCaReadiness(
        configured=True, fingerprints=(), refusal=ConnectorCaRefusal.UNREADABLE
    )
