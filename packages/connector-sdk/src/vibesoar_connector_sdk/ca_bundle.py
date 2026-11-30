"""The deployment's CA bundle for connector egress (AN-037, NFR-09, ADR 0018 CG2).

A bank's internal products (its OpenCTI, its SIEM) carry certificates of the bank's own CA.
``VIBESOAR_CONNECTOR_CA_FILE`` names an optional PEM bundle of such CA certificates. The
connector transports (``vibesoar_connector_sdk.http``) trust it **in addition to** certifi's
bundle, never instead of it, and never through ``trust_env``, ``SSL_CERT_FILE``,
``SSL_CERT_DIR`` or ``REQUESTS_CA_BUNDLE``. Hostname checks and the TLS 1.2 minimum stay as
they are. The secrets provider's ``VIBESOAR_SECRETS_CA_FILE`` is a separate setting.

The file is read and checked when the process starts (the API's and the worker's settings
call :func:`configure_connector_ca`). Each of these refuses the start with its reason code,
fail closed, never a silent fall back to certifi only (:class:`ConnectorCaRefusal`):

- the file cannot be read, or is larger than ``MAX_CA_FILE_BYTES``;
- it holds a private key (any ``PRIVATE KEY`` block): a CA bundle is public, a key in it
  means the wrong file was mounted;
- it holds something other than ``CERTIFICATE`` blocks, or a block that does not parse;
- it holds no certificate;
- a certificate is not a CA (OpenSSL's own test, ``X509_check_ca``: a leaf with
  ``CA:FALSE`` or without basic constraints and key usage is refused);
- a certificate is not valid now (expired or not yet valid).

Errors and the start log name the reason code and the SHA-256 fingerprints of the CA
certificates, never the file's content and never its path. A process that never called
:func:`configure_connector_ca` reads the variable itself on its first connector transport,
with the same checks (an error there fails the transport, never falls back).

Child processes (AN-052): a scenario child (connector, flow and notebook scenarios) gets a
**copy of the checked bundle**, never the parent's path: :func:`write_child_ca` writes the
certificates the parent checked at start (PEM, certificates only) into the child's private
directory and names that copy in the child's ``VIBESOAR_CONNECTOR_CA_FILE``. The child
trusts exactly what the parent trusts and ``/readyz`` reports, even when the file on disk
changed after the start; the child checks the copy again on its first transport.

Readiness (AN-052): :func:`connector_ca_readiness` names the fingerprints this process
trusts and checks the configured file again, so a file that can no longer be read or no
longer passes the checks (a CA that expired, a deleted mount) shows on ``/readyz`` before
the next start refuses it. It never raises.
"""

import hashlib
import os
import re
import ssl
import time
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Final

CA_FILE_ENV: Final = "VIBESOAR_CONNECTOR_CA_FILE"
MAX_CA_FILE_BYTES: Final = 1024 * 1024
"""certifi's whole bundle is about 300 KiB; a bank's own bundle is a few certificates."""

_BEGIN = re.compile(rb"-----BEGIN ([^\r\n-]{1,64})-----")
_CERTIFICATE = re.compile(
    rb"-----BEGIN CERTIFICATE-----\r?\n([A-Za-z0-9+/=\r\n]+?)-----END CERTIFICATE-----"
)


class ConnectorCaRefusal(StrEnum):
    """Why a CA file refuses the start."""

    UNREADABLE = "connector_ca_unreadable"
    TOO_LARGE = "connector_ca_too_large"
    PRIVATE_KEY = "connector_ca_private_key"
    MALFORMED = "connector_ca_malformed"
    NO_CERTIFICATE = "connector_ca_no_certificate"
    NOT_A_CA = "connector_ca_not_a_ca"
    NOT_VALID_NOW = "connector_ca_not_valid_now"


class ConnectorCaFileError(Exception):
    """The CA file refuses the start. Names the setting and the reason code only.

    Not a ``ValueError`` on purpose: raised from a settings validator, it passes through
    pydantic unchanged, so the start error never echoes the input (the path)."""

    def __init__(self, reason: ConnectorCaRefusal) -> None:
        self.reason = reason
        super().__init__(f"{CA_FILE_ENV} refused: {reason.value}")


@dataclass(frozen=True)
class ConnectorCaBundle:
    """The checked CA certificates of the file (DER), in file order, without duplicates."""

    certificates: tuple[bytes, ...]

    def __repr__(self) -> str:
        return f"ConnectorCaBundle(fingerprints={list(self.fingerprints)!r})"

    @property
    def fingerprints(self) -> tuple[str, ...]:
        """``sha256:<hex>`` of each CA certificate's DER, as ``openssl x509 -fingerprint
        -sha256`` prints it without the colons."""
        return tuple(f"sha256:{hashlib.sha256(der).hexdigest()}" for der in self.certificates)

    @property
    def cadata(self) -> bytes:
        """The certificates for ``SSLContext.load_verify_locations(cadata=...)``."""
        return b"".join(self.certificates)

    @property
    def pem(self) -> bytes:
        """The certificates as a PEM bundle (nothing else: no comment, no key)."""
        return "".join(ssl.DER_cert_to_PEM_cert(der) for der in self.certificates).encode("ascii")


def _read(path: Path) -> bytes:
    try:
        with path.open("rb") as handle:
            data = handle.read(MAX_CA_FILE_BYTES + 1)
    except OSError:
        raise ConnectorCaFileError(ConnectorCaRefusal.UNREADABLE) from None
    if len(data) > MAX_CA_FILE_BYTES:
        raise ConnectorCaFileError(ConnectorCaRefusal.TOO_LARGE)
    return data


def _check_ca(der: bytes, now: float) -> None:
    """``get_ca_certs()`` lists only what OpenSSL's ``X509_check_ca`` accepts as a CA, so
    a file that loads but lists no single CA is ``not_a_ca``."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    try:
        context.load_verify_locations(cadata=der)
    except ssl.SSLError:
        raise ConnectorCaFileError(ConnectorCaRefusal.MALFORMED) from None
    accepted_cas = context.get_ca_certs()
    if len(accepted_cas) != 1:
        raise ConnectorCaFileError(ConnectorCaRefusal.NOT_A_CA)
    info = accepted_cas[0]
    try:
        not_before = ssl.cert_time_to_seconds(str(info["notBefore"]))
        not_after = ssl.cert_time_to_seconds(str(info["notAfter"]))
    except (KeyError, ValueError):
        raise ConnectorCaFileError(ConnectorCaRefusal.MALFORMED) from None
    if not not_before <= now <= not_after:
        raise ConnectorCaFileError(ConnectorCaRefusal.NOT_VALID_NOW)


def parse_ca_pem(data: bytes, *, now: float | None = None) -> ConnectorCaBundle:
    """The CA certificates of a PEM bundle, checked as the module docstring says.

    Text outside the blocks (comments, as in certifi's bundle) is allowed."""
    labels = _BEGIN.findall(data)
    if any(b"PRIVATE KEY" in label for label in labels) or b"PRIVATE KEY-----" in data:
        raise ConnectorCaFileError(ConnectorCaRefusal.PRIVATE_KEY)
    if any(label != b"CERTIFICATE" for label in labels):
        raise ConnectorCaFileError(ConnectorCaRefusal.MALFORMED)
    blocks = _CERTIFICATE.findall(data)
    if len(blocks) != len(labels) or data.count(b"-----END ") != len(labels):
        raise ConnectorCaFileError(ConnectorCaRefusal.MALFORMED)
    if not blocks:
        raise ConnectorCaFileError(ConnectorCaRefusal.NO_CERTIFICATE)
    moment = time.time() if now is None else now
    certificates: list[bytes] = []
    for body in blocks:
        try:
            der = ssl.PEM_cert_to_DER_cert(
                "-----BEGIN CERTIFICATE-----\n"
                + body.decode("ascii")
                + "-----END CERTIFICATE-----\n"
            )
        except (ValueError, UnicodeDecodeError):
            raise ConnectorCaFileError(ConnectorCaRefusal.MALFORMED) from None
        if not der:
            raise ConnectorCaFileError(ConnectorCaRefusal.MALFORMED)
        _check_ca(der, moment)
        if der not in certificates:
            certificates.append(der)
    return ConnectorCaBundle(tuple(certificates))


def load_ca_file(path: Path, *, now: float | None = None) -> ConnectorCaBundle:
    """Reads and checks the CA file (``ConnectorCaFileError`` with the reason otherwise)."""
    return parse_ca_pem(_read(path), now=now)


@dataclass
class _State:
    configured: bool = False
    bundle: ConnectorCaBundle | None = None
    path: Path | None = None


_state = _State()


def configure_connector_ca(path: Path | None) -> ConnectorCaBundle | None:
    """At process start: reads and checks ``path`` (``None``: certifi only) and makes it
    what every connector transport of this process trusts besides certifi. Raises
    ``ConnectorCaFileError`` (and keeps nothing) when the file is refused."""
    bundle = None if path is None else load_ca_file(path)
    _state.bundle = bundle
    _state.path = path
    _state.configured = True
    return bundle


def connector_ca() -> ConnectorCaBundle | None:
    """The CA bundle connector transports trust besides certifi; ``None`` for certifi only.

    Without :func:`configure_connector_ca`, read once from ``VIBESOAR_CONNECTOR_CA_FILE``
    (unset or empty: none) with the same checks."""
    if not _state.configured:
        raw = os.environ.get(CA_FILE_ENV, "").strip()
        configure_connector_ca(Path(raw) if raw else None)
    return _state.bundle


def reset_connector_ca() -> None:
    """Forget the configured bundle (tests): the next transport reads the variable again."""
    _state.configured = False
    _state.bundle = None
    _state.path = None


CHILD_CA_NAME: Final = "connector-ca.pem"
"""The copy's name in a child's private directory."""
_EXCLUSIVE_CREATE_NO_FOLLOW: Final = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW


def write_child_ca(directory: Path) -> dict[str, str]:
    """The child's CA setting: ``{VIBESOAR_CONNECTOR_CA_FILE: <copy>}`` after writing this
    process's checked bundle into ``directory`` (the child's private directory), or ``{}``
    when this process trusts certifi only. Raises ``ConnectorCaFileError`` when this
    process's own setting is refused (a process that never configured it and reads a bad
    variable now): the caller must not start the child. The copy is an exclusive create
    that never writes through a file or link someone else put there."""
    bundle = connector_ca()
    if bundle is None:
        return {}
    target = directory / CHILD_CA_NAME
    descriptor = os.open(target, _EXCLUSIVE_CREATE_NO_FOLLOW, 0o600)
    with os.fdopen(descriptor, "wb") as handle:
        handle.write(bundle.pem)
    return {CA_FILE_ENV: str(target)}


@dataclass(frozen=True)
class ConnectorCaReadiness:
    """What ``/readyz`` shows: the fingerprints this process trusts (empty without a CA
    file) and, when the configured file fails its checks now, the reason code."""

    configured: bool
    fingerprints: tuple[str, ...]
    refusal: ConnectorCaRefusal | None = None


def connector_ca_readiness(*, now: float | None = None) -> ConnectorCaReadiness:
    """This process's connector CA for ``/readyz``; reads and checks the configured file
    again (at most ``MAX_CA_FILE_BYTES``). Never raises, never names the path."""
    try:
        bundle = connector_ca()
    except ConnectorCaFileError as error:
        return ConnectorCaReadiness(configured=True, fingerprints=(), refusal=error.reason)
    path = _state.path
    if bundle is None or path is None:
        return ConnectorCaReadiness(configured=False, fingerprints=())
    refusal: ConnectorCaRefusal | None = None
    try:
        load_ca_file(path, now=now)
    except ConnectorCaFileError as error:
        refusal = error.reason
    return ConnectorCaReadiness(configured=True, fingerprints=bundle.fingerprints, refusal=refusal)


__all__ = [
    "CA_FILE_ENV",
    "CHILD_CA_NAME",
    "MAX_CA_FILE_BYTES",
    "ConnectorCaBundle",
    "ConnectorCaFileError",
    "ConnectorCaReadiness",
    "ConnectorCaRefusal",
    "configure_connector_ca",
    "connector_ca",
    "connector_ca_readiness",
    "load_ca_file",
    "parse_ca_pem",
    "reset_connector_ca",
    "write_child_ca",
]
