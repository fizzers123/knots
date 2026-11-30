import json
import secrets
import subprocess
from pathlib import Path

import pytest

from vibesoar_connector_sdk import (
    REDACTED,
    DevFileSecretsProvider,
    SecretNotFoundError,
    SecretRedactor,
    SecretsProvider,
)
from vibesoar_connector_sdk.secrets import DEV_SECRETS_FILE

REPO = Path(__file__).resolve().parents[3]


def write(path: Path, values: dict[str, str]) -> Path:
    path.write_text(json.dumps(values), encoding="utf-8")
    return path


async def test_dev_provider_reads_the_file_and_registers_for_redaction(tmp_path: Path) -> None:
    value = secrets.token_hex(16)
    provider = DevFileSecretsProvider(write(tmp_path / "s.json", {"edr/token": value}))

    secret = await provider.get("edr/token")

    assert secret.get_secret_value() == value
    assert value not in repr(secret)
    assert value not in repr(provider)
    assert provider.redactor.redact_text(f"Bearer {value}") == f"Bearer {REDACTED}"


async def test_dev_provider_picks_up_rotation(tmp_path: Path) -> None:
    path = write(tmp_path / "s.json", {"edr/token": secrets.token_hex(8)})
    provider = DevFileSecretsProvider(path)
    await provider.get("edr/token")
    rotated = secrets.token_hex(8)
    write(path, {"edr/token": rotated})
    assert (await provider.get("edr/token")).get_secret_value() == rotated


async def test_unknown_reference_names_the_reference_only(tmp_path: Path) -> None:
    value = secrets.token_hex(16)
    provider = DevFileSecretsProvider(write(tmp_path / "s.json", {"edr/token": value}))
    with pytest.raises(SecretNotFoundError) as info:
        await provider.get("edr/other")
    assert "edr/other" in str(info.value)
    assert value not in str(info.value)


async def test_missing_file_means_no_secrets(tmp_path: Path) -> None:
    with pytest.raises(SecretNotFoundError):
        await DevFileSecretsProvider(tmp_path / "absent.json").get("x")


@pytest.mark.parametrize("content", ['{"a": 1}', "not json", '["x"]'])
async def test_invalid_file_is_rejected_without_echoing_content(
    tmp_path: Path, content: str
) -> None:
    path = tmp_path / "s.json"
    path.write_text(content.replace("x", "leakycontent"), encoding="utf-8")
    with pytest.raises(ValueError, match="JSON object") as info:
        await DevFileSecretsProvider(path).get("a")
    assert "leakycontent" not in str(info.value)
    assert info.value.__cause__ is None


def test_dev_provider_satisfies_the_protocol(tmp_path: Path) -> None:
    provider: SecretsProvider = DevFileSecretsProvider(tmp_path / "s.json")
    assert provider.redactor is not None


def test_redactor_handles_nested_json_and_overlaps() -> None:
    redactor = SecretRedactor()
    short, long_ = secrets.token_hex(4), secrets.token_hex(12)
    redactor.register(short)
    redactor.register(long_ + short)
    too_short_to_redact_safely = "abc"
    redactor.register(too_short_to_redact_safely)

    out = redactor.redact_json(
        {"a": [f"x{long_}{short}y", {"k": short}], short: 1, "n": None, "abc": "abc"}
    )

    assert out == {
        "a": [f"x{REDACTED}y", {"k": REDACTED}],
        REDACTED: 1,
        "n": None,
        "abc": "abc",
    }


def test_default_dev_file_is_git_ignored() -> None:
    result = subprocess.run(  # noqa: S603 - fixed arguments
        ["git", "check-ignore", "--quiet", str(DEV_SECRETS_FILE)],  # noqa: S607 git from PATH, as in development
        cwd=REPO,
        check=False,
    )
    assert result.returncode == 0, f"{DEV_SECRETS_FILE} must be git-ignored"
