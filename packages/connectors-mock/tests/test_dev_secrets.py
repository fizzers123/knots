"""Bug 1: local-dev-only mock tokens in the dev secrets file (NFR-08)."""

import json
import re
import stat
from pathlib import Path

import pytest
import yaml

from vibesoar_connector_sdk import DevFileSecretsProvider, SecretNotFoundError
from vibesoar_connectors_mock import build_suite, ensure_dev_secrets, mock_token_refs
from vibesoar_connectors_mock.cli import main
from vibesoar_connectors_mock.devsecrets import (
    ADMIN_TOKEN_REF,
    ensure_local_keys,
    mock_connector_ids,
)
from vibesoar_connectors_mock.remote import wire
from vibesoar_connectors_mock.sources import build_sources


def test_every_mock_gets_a_reference() -> None:
    """The KN-013 signal sources get one too."""
    refs = mock_token_refs()
    assert len(refs) == len(mock_connector_ids())
    assert "fortigate/api-token" in refs
    assert "sentinel/api-token" in refs
    assert {r.split("/")[0] for r in refs} == set(build_suite().ids()) | set(build_sources().ids())


def test_tokens_are_added_once_and_existing_entries_kept(tmp_path: Path) -> None:
    """LR-6: the mock world's admin token never goes into the connectors' file, which the
    API, the worker and every scenario child read (vs-mockworld dev-secrets keeps it apart)."""
    path = tmp_path / "secrets" / "dev-secrets.json"
    path.parent.mkdir(mode=0o700)
    path.write_text(json.dumps({"audit/checkpoint-hmac-key": "keep-me-0123456789"}))

    added = ensure_dev_secrets(path)
    assert added == mock_token_refs()
    assert ADMIN_TOKEN_REF not in json.loads(path.read_text())
    values = json.loads(path.read_text())
    assert values["audit/checkpoint-hmac-key"] == "keep-me-0123456789"
    tokens = [values[r] for r in added]
    assert all(len(t) >= 32 for t in tokens)
    assert len(set(tokens)) == len(mock_connector_ids()), "one random token per mock"
    assert stat.S_IMODE(path.stat().st_mode) == 0o600

    assert ensure_dev_secrets(path) == []
    assert json.loads(path.read_text()) == values


def test_a_fresh_file_and_directory_are_private(tmp_path: Path) -> None:
    path = tmp_path / "new" / "dev-secrets.json"
    ensure_dev_secrets(path)
    assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700
    assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_a_broken_file_is_refused_without_echoing_it(tmp_path: Path) -> None:
    path = tmp_path / "dev-secrets.json"
    path.write_text('{"x": 1, "secret": "do-not-print-me"')
    with pytest.raises(ValueError, match="JSON object") as raised:
        ensure_dev_secrets(path)
    assert "do-not-print-me" not in str(raised.value)


async def test_mocks_authenticate_with_the_generated_tokens(tmp_path: Path) -> None:
    """Before the file exists, the mocks are in the worker's situation in the e2e run."""
    path = tmp_path / "dev-secrets.json"
    provider = DevFileSecretsProvider(path)
    suite = build_suite(secrets=provider)
    with pytest.raises(SecretNotFoundError):
        await suite.fortigate.health()
    sources = build_sources(secrets=provider, generate=False)
    with pytest.raises(SecretNotFoundError):
        await sources.sentinel.health()
    ensure_dev_secrets(path)
    for mock in suite.all():
        await mock.health()
    for source in sources.all():
        await source.health()


def test_cli_writes_the_file_and_never_prints_a_value(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = tmp_path / "dev-secrets.json"
    assert main(["dev-secrets", "--file", str(path)]) == 0
    out = capsys.readouterr().out
    assert f"{len(mock_connector_ids())} mock token(s) added" in out
    for value in json.loads(path.read_text()).values():
        assert value not in out
    assert main(["dev-secrets", "--file", str(path)]) == 0
    assert "0 mock token(s) added" in capsys.readouterr().out


def test_the_admin_token_reference_is_the_mock_worlds() -> None:
    assert wire.ADMIN_TOKEN_REF == ADMIN_TOKEN_REF


def test_an_existing_admin_token_is_kept(tmp_path: Path) -> None:
    path = tmp_path / "dev-secrets.json"
    path.write_text(json.dumps({ADMIN_TOKEN_REF: "keep-this-admin-token-0123456789"}))
    assert ADMIN_TOKEN_REF not in ensure_dev_secrets(path)
    assert json.loads(path.read_text())[ADMIN_TOKEN_REF] == "keep-this-admin-token-0123456789"


ROOT = Path(__file__).resolve().parents[3]
SUBJECT_KEY_REF = "insider/subject-key"
"""``vibesoar_api.insider_cases.subject_key.DEFAULT_REFERENCE``."""


def test_the_cli_adds_the_insider_subject_key_once_and_never_prints_it(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The API refuses a shorter key than 32 characters (insider_subject_key_unavailable)."""
    path = tmp_path / "secrets" / "dev-secrets.json"
    assert main(["dev-secrets", "--file", str(path)]) == 0
    out = capsys.readouterr().out
    assert "1 local key(s) added" in out
    values = json.loads(path.read_text())
    key = values[SUBJECT_KEY_REF]
    shortest_key_the_api_accepts = 32
    assert len(key) >= shortest_key_the_api_accepts
    assert key not in out
    assert all(v != key for r, v in values.items() if r != SUBJECT_KEY_REF)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert main(["dev-secrets", "--file", str(path)]) == 0
    assert "0 local key(s) added" in capsys.readouterr().out
    assert json.loads(path.read_text())[SUBJECT_KEY_REF] == key, "kept, never rotated"


def test_every_stack_draws_its_own_subject_key(tmp_path: Path) -> None:
    keys = set()
    for name in ("one", "two"):
        path = tmp_path / name / "dev-secrets.json"
        ensure_local_keys(path)
        keys.add(json.loads(path.read_text())[SUBJECT_KEY_REF])
    assert len(keys) == 2


async def test_the_api_reads_the_key_through_the_dev_secrets_provider(tmp_path: Path) -> None:
    path = tmp_path / "dev-secrets.json"
    provider = DevFileSecretsProvider(path)
    with pytest.raises(SecretNotFoundError):
        await provider.get(SUBJECT_KEY_REF)
    ensure_local_keys(path)
    assert len((await provider.get(SUBJECT_KEY_REF)).get_secret_value()) >= 32


def test_the_stack_provisions_it_for_the_api() -> None:
    """The compose init service ``dev-secrets`` (every stack: the dev stack, the e2e slots,
    the homelab, which runs the same service) runs ``vs-sim dev-secrets`` on the file the
    API reads through its default provider (``file``). The homelab file uses compose's own
    tags (``!reset``), so its service block is read as text."""
    compose = yaml.safe_load((ROOT / "infra" / "docker-compose.yml").read_text())
    services = compose["services"]
    command = " ".join(services["dev-secrets"]["command"])
    assert "vs-sim dev-secrets --file /run/vibesoar/secrets/dev-secrets.json" in command
    api = services["api"]["environment"]
    assert api["VIBESOAR_DEV_SECRETS_FILE"] == "/run/vibesoar/secrets/dev-secrets.json"
    assert "VIBESOAR_SECRETS_PROVIDER" not in api or api["VIBESOAR_SECRETS_PROVIDER"] == "file"
    homelab = (ROOT / "infra" / "homelab" / "docker-compose.homelab.yml").read_text()
    block = re.search(r"^  dev-secrets:\n((?:    .*\n)+)", homelab, re.MULTILINE)
    assert block is not None
    assert "command" not in block.group(1), "the homelab runs the base command too"
