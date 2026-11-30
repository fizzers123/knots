"""The signed report: canonical hash, the signature with the report key, binding to the
backend, and the configuration hash."""

import base64
import hashlib
import hmac
from datetime import UTC, datetime

import pytest

from vibesoar_contracts.layers import (
    ConformanceCase,
    ConformanceCaseResult,
    ConformanceEnvironment,
    ConformanceReportUpload,
)
from vibesoar_layers.conformance.report import (
    ReportKeyError,
    check_upload,
    configuration_sha256,
    key_id,
    report_sha256,
    sign,
    signed_upload,
)

from .conftest import KEY

RAN_AT = datetime(2026, 11, 3, 9, 30, tzinfo=UTC)
CASES = [ConformanceCaseResult(case=c, passed=True, duration_ms=3) for c in ConformanceCase]


def _upload(key: bytes = KEY, backend_id: str = "fakelake") -> ConformanceReportUpload:
    return signed_upload(
        key,
        backend_id=backend_id,
        adapter_version="1.0.0",
        configuration_sha256=configuration_sha256({"instanceId": "lakehouse-prod"}),
        environment=ConformanceEnvironment.DEPLOYMENT,
        cases=CASES,
        ran_at=RAN_AT,
    )


def test_a_signed_report_verifies_after_a_json_round_trip() -> None:
    upload = _upload()
    again = ConformanceReportUpload.model_validate_json(upload.model_dump_json(by_alias=True))
    check = check_upload("fakelake", again, KEY)
    assert (check.hash_ok, check.signature_ok, check.verified) == (True, True, True)
    assert upload.key_id == key_id(KEY)
    assert KEY.decode() not in upload.model_dump_json()


def test_the_hash_is_canonical_whatever_the_order_of_cases() -> None:
    forward = report_sha256(
        backend_id="fakelake",
        adapter_version="1.0.0",
        configuration_sha256="a" * 64,
        environment=ConformanceEnvironment.CI,
        cases=CASES,
        ran_at=RAN_AT,
    )
    backward = report_sha256(
        backend_id="fakelake",
        adapter_version="1.0.0",
        configuration_sha256="a" * 64,
        environment=ConformanceEnvironment.CI,
        cases=list(reversed(CASES)),
        ran_at=RAN_AT.astimezone(),
    )
    assert forward == backward


def test_a_report_of_another_backend_or_a_changed_field_fails_the_hash() -> None:
    upload = _upload()
    assert not check_upload("databricks", upload, KEY).hash_ok
    changed = upload.model_copy(update={"adapter_version": "1.0.1"})
    assert not check_upload("fakelake", changed, KEY).verified
    failed = list(upload.cases)
    failed[0] = failed[0].model_copy(update={"passed": False})
    assert not check_upload("fakelake", upload.model_copy(update={"cases": failed}), KEY).hash_ok


def test_another_key_or_no_key_does_not_verify_the_signature() -> None:
    upload = _upload()
    other = b"another-deployment-key-0123456789abcdef"
    assert check_upload("fakelake", upload, other) == check_upload("fakelake", upload, None)
    assert not check_upload("fakelake", upload, other).signature_ok
    forged = upload.model_copy(update={"signature": sign(other, upload.report_sha256)})
    assert not check_upload("fakelake", forged, KEY).signature_ok


def test_the_report_signature_is_not_an_audit_checkpoint_mac() -> None:
    """Domain separation: even a report key reused as a checkpoint key (ADR 0006, which
    LY-040 forbids) never signs the same message."""
    upload = _upload()
    plain = hmac.new(KEY, upload.report_sha256.encode(), hashlib.sha256).digest()
    assert base64.b64encode(plain).decode() != upload.signature


def test_a_short_key_is_refused_and_named_without_its_value() -> None:
    with pytest.raises(ReportKeyError) as error:
        _upload(key=b"short")
    assert "short" not in str(error.value)


def test_the_configuration_hash_ignores_key_order_and_changes_with_any_value() -> None:
    a = configuration_sha256({"instanceId": "lakehouse-prod", "cap": "confidential"})
    b = configuration_sha256({"cap": "confidential", "instanceId": "lakehouse-prod"})
    c = configuration_sha256({"cap": "internal", "instanceId": "lakehouse-prod"})
    assert a == b != c
