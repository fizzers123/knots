"""The conformance report key is its own secret (LY-040): ``VIBESOAR_LAYERS_REPORT_KEY_REF``
(``layers/conformance-report-hmac-key``), never the audit checkpoint key of ADR 0006. The API
verifies a report with it and never loads the checkpoint key: whoever holds that key can
also forge checkpoints."""

import json
from pathlib import Path

import httpx
import pytest
from fastapi import FastAPI

from vibesoar_api.layers.settings import get_report_key
from vibesoar_audit import checkpoints
from vibesoar_audit.settings import AuditSettings
from vibesoar_layers.conformance.key import REPORT_KEY_REF, ReportKeySettings

from .conftest import Caller, body, report

REPORT_KEY = "layers-report-test-key-0123456789abcdef"
"""Test keys (no deployment's secret), at least 32 bytes each."""
CHECKPOINT_KEY = "audit-checkpoint-test-key-0123456789abcdef"


def _write(path: Path, values: dict[str, str]) -> None:
    path.write_text(json.dumps(values))


@pytest.fixture
def secrets_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Both keys in the development secrets file; the checkpoint key loader must not run."""
    path = tmp_path / "dev-secrets.json"
    path.write_text(
        json.dumps({REPORT_KEY_REF: REPORT_KEY, "audit/checkpoint-hmac-key": CHECKPOINT_KEY})
    )
    for name in ("VIBESOAR_DEV_SECRETS_FILE", "VIBESOAR_AUDIT_SECRETS_FILE"):
        monkeypatch.setenv(name, str(path))
    monkeypatch.delenv("VIBESOAR_LAYERS_REPORT_KEY_REF", raising=False)
    monkeypatch.delenv("VIBESOAR_AUDIT_CHECKPOINT_KEY_REF", raising=False)

    async def never(*_: object) -> bytes:
        raise AssertionError("the API never loads the audit checkpoint key")

    monkeypatch.setattr(checkpoints, "load_key", never)
    return path


async def test_the_report_key_is_not_the_checkpoint_key(
    secrets_file: Path, app: FastAPI, client: httpx.AsyncClient, caller: Caller
) -> None:
    """Without the override the API reads its own key from the secrets file."""
    assert ReportKeySettings().layers_report_key_ref == REPORT_KEY_REF
    assert AuditSettings().checkpoint_key_ref != REPORT_KEY_REF
    assert await get_report_key() == REPORT_KEY.encode()

    del app.dependency_overrides[get_report_key]
    caller.use("admin1")
    base = "/layers/backends/fakelake/conformance-reports"
    signed = await client.post(base, json=body(report(key=REPORT_KEY.encode())))
    assert signed.status_code == 201, signed.text
    assert signed.json()["signatureVerified"] is True
    by_checkpoint_key = await client.post(base, json=body(report(key=CHECKPOINT_KEY.encode())))
    assert by_checkpoint_key.status_code == 201, by_checkpoint_key.text
    assert by_checkpoint_key.json()["signatureVerified"] is False


async def test_without_the_report_key_a_report_is_stored_unverified(
    secrets_file: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _write(secrets_file, {"audit/checkpoint-hmac-key": CHECKPOINT_KEY})
    assert await get_report_key() is None
    _write(secrets_file, {REPORT_KEY_REF: "too-short"})
    assert await get_report_key() is None
    monkeypatch.setenv("VIBESOAR_LAYERS_REPORT_KEY_REF", "layers/report-key-2027")
    _write(secrets_file, {"layers/report-key-2027": REPORT_KEY})
    assert await get_report_key() == REPORT_KEY.encode()
