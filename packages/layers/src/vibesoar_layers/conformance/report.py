"""The signed conformance report (ADR 0019 section 5.3, LAYERS L14; ADR 0006 for the key).

A report names exactly one backend, its adapter version and its configuration hash, the
environment it ran in, every case with pass or fail, and when it ran. Its SHA-256 is
taken over the **canonical** JSON of those fields (UTF-8, sorted keys, no insignificant
whitespace), the backend id included, so a report of one backend can never be uploaded
for another.

The signature is an HMAC-SHA256 under the deployment's report key (LY-040: its own
secret, ``VIBESOAR_LAYERS_REPORT_KEY_REF``, from the secrets provider, never the database
and never the audit checkpoint key of ADR 0006; see :mod:`.key`), over a domain-separated
message (``vibesoar.layers.conformance-report:<sha256>``), so a report signature can never
pass for an audit checkpoint's MAC even where an operator reused a key. It
is base64-encoded, as ``ConformanceReportUpload.signature`` expects. ``key_id`` is a
fingerprint of the key (``hmac-sha256:`` and 16 hex digits of a domain-separated SHA-256),
never the key or its secrets reference.

The configuration hash is the SHA-256 of the canonical JSON of the adapter's non-secret
configuration (instance, host, cap, settings): the same function at report time, at
activation and in the worker's loader, so a changed configuration needs a new report.

Everything here is pure: no clock unless passed, no I/O.
"""

import base64
import hashlib
import hmac
import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Final

from pydantic import JsonValue

from vibesoar_contracts.layers import (
    ConformanceCaseResult,
    ConformanceEnvironment,
    ConformanceReportUpload,
)

SIGNATURE_DOMAIN: Final = b"vibesoar.layers.conformance-report:"
KEY_ID_DOMAIN: Final = b"vibesoar.layers.conformance-key:"
KEY_ID_PREFIX: Final = "hmac-sha256:"
MIN_KEY_BYTES: Final = 32
"""As long as the audit checkpoint key must be (ADR 0006)."""


class ReportKeyError(ValueError):
    """The signing key cannot be used. The message never contains the key."""


def canonical_json(value: JsonValue) -> bytes:
    """UTF-8, sorted keys, no insignificant whitespace."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )


def configuration_sha256(configuration: Mapping[str, JsonValue]) -> str:
    """The configuration hash a report and an activation name (no secrets in it, ever)."""
    return hashlib.sha256(canonical_json(dict(configuration))).hexdigest()


def _utc(moment: datetime) -> str:
    if moment.tzinfo is None or moment.utcoffset() is None:
        msg = "ran_at must be timezone aware"
        raise ValueError(msg)
    return moment.astimezone(UTC).isoformat()


def report_body(
    *,
    backend_id: str,
    adapter_version: str,
    configuration_sha256: str,
    environment: ConformanceEnvironment,
    cases: Sequence[ConformanceCaseResult],
    ran_at: datetime,
) -> dict[str, JsonValue]:
    """The signed fields, in their canonical form (cases sorted by name)."""
    ordered = sorted(cases, key=lambda c: c.case.value)
    return {
        "backendId": backend_id,
        "adapterVersion": adapter_version,
        "configurationSha256": configuration_sha256,
        "environment": environment.value,
        "cases": [c.model_dump(mode="json", by_alias=True) for c in ordered],
        "ranAt": _utc(ran_at),
    }


def report_sha256(
    *,
    backend_id: str,
    adapter_version: str,
    configuration_sha256: str,
    environment: ConformanceEnvironment,
    cases: Sequence[ConformanceCaseResult],
    ran_at: datetime,
) -> str:
    body = report_body(
        backend_id=backend_id,
        adapter_version=adapter_version,
        configuration_sha256=configuration_sha256,
        environment=environment,
        cases=cases,
        ran_at=ran_at,
    )
    return hashlib.sha256(canonical_json(body)).hexdigest()


def _check_key(key: bytes) -> None:
    if len(key) < MIN_KEY_BYTES:
        msg = f"the signing key must be at least {MIN_KEY_BYTES} bytes"
        raise ReportKeyError(msg)


def key_id(key: bytes) -> str:
    """A fingerprint of the key: names which key signed, reveals nothing of it."""
    _check_key(key)
    return KEY_ID_PREFIX + hashlib.sha256(KEY_ID_DOMAIN + key).hexdigest()[:16]


def sign(key: bytes, sha256: str) -> str:
    _check_key(key)
    mac = hmac.new(key, SIGNATURE_DOMAIN + sha256.encode("ascii"), hashlib.sha256).digest()
    return base64.b64encode(mac).decode("ascii")


def signature_ok(key: bytes, sha256: str, signature: str) -> bool:
    if len(key) < MIN_KEY_BYTES:
        return False
    return hmac.compare_digest(sign(key, sha256), signature)


def signed_upload(
    key: bytes,
    *,
    backend_id: str,
    adapter_version: str,
    configuration_sha256: str,
    environment: ConformanceEnvironment,
    cases: Sequence[ConformanceCaseResult],
    ran_at: datetime,
) -> ConformanceReportUpload:
    """The body of ``uploadConformanceReport``, signed with ``key``."""
    sha = report_sha256(
        backend_id=backend_id,
        adapter_version=adapter_version,
        configuration_sha256=configuration_sha256,
        environment=environment,
        cases=cases,
        ran_at=ran_at,
    )
    return ConformanceReportUpload(
        adapter_version=adapter_version,
        configuration_sha256=configuration_sha256,
        environment=environment,
        cases=sorted(cases, key=lambda c: c.case.value),
        ran_at=ran_at.astimezone(UTC),
        report_sha256=sha,
        signature=sign(key, sha),
        key_id=key_id(key),
    )


@dataclass(frozen=True, slots=True)
class UploadCheck:
    """What the API checks of an upload before it stores it."""

    hash_ok: bool
    """``reportSha256`` is the hash of the uploaded fields for this backend."""
    signature_ok: bool
    """The deployment's key signed it (and the key id names that key)."""

    @property
    def verified(self) -> bool:
        return self.hash_ok and self.signature_ok


def check_upload(
    backend_id: str, upload: ConformanceReportUpload, key: bytes | None
) -> UploadCheck:
    """Recompute the hash and check the signature. Without a usable key, the signature is
    not verified (the report is stored, and an activation refuses it: ``report_unsigned``)."""
    expected = report_sha256(
        backend_id=backend_id,
        adapter_version=upload.adapter_version,
        configuration_sha256=upload.configuration_sha256,
        environment=upload.environment,
        cases=upload.cases,
        ran_at=upload.ran_at,
    )
    hash_ok = hmac.compare_digest(expected, upload.report_sha256)
    signed = (
        key is not None
        and len(key) >= MIN_KEY_BYTES
        and upload.key_id == key_id(key)
        and signature_ok(key, upload.report_sha256, upload.signature)
    )
    return UploadCheck(hash_ok=hash_ok, signature_ok=hash_ok and signed)
