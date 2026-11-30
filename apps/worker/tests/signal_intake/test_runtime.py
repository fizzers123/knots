"""Wiring: the simulator registers the eight sources apart from the action mocks."""

from pathlib import Path

import pytest
from pydantic import SecretStr

from vibesoar_connector_sdk import SecretNotFoundError
from vibesoar_connectors_mock import ensure_dev_secrets
from vibesoar_connectors_mock.sources import SOURCE_IDS
from vibesoar_worker.signals import runtime
from vibesoar_worker.signals.runtime import RuntimeSettings, build_default_intake


async def test_the_live_simulator_registers_every_source(tmp_path: Path) -> None:
    """The simulated sources authenticate with the dev tokens (``vs-sim dev-secrets``)."""
    secrets_file = tmp_path / "dev-secrets.json"
    settings = RuntimeSettings(
        database_url=SecretStr("postgresql://nobody@127.0.0.1:1/none"),
        signals_simulator="live",
        dev_secrets_file=secrets_file,
    )
    intake = await build_default_intake(settings)
    assert intake.sources == list(SOURCE_IDS)
    assert intake.floors["dlp-gateway"].value == "confidential"
    source = intake.connectors["sentinel"]
    with pytest.raises(SecretNotFoundError):
        await source.health()
    ensure_dev_secrets(secrets_file)
    await source.health()


async def test_without_the_simulator_there_is_nothing_to_read() -> None:
    settings = RuntimeSettings(
        database_url=SecretStr("postgresql://nobody@127.0.0.1:1/none"), signals_simulator="off"
    )
    intake = await build_default_intake(settings)
    assert intake.sources == []
    assert await intake.poll_once() == []


def test_settings_reject_unknown_simulator_modes() -> None:
    with pytest.raises(ValueError, match="signals_simulator"):
        RuntimeSettings.model_validate({"signals_simulator": "replay"})
    runtime.configure(None)
