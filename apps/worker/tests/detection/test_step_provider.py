"""FT-061 contract 3, its own tests (FT-062): Detection's ``detect`` provider is the loaded
``connectors`` version's; before the domain's first activation the ``step_providers`` row
decides, else the configured default."""

from dataclasses import replace
from pathlib import Path

from sqlalchemy import delete
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from vibesoar_connector_sdk import ConnectorRegistry
from vibesoar_contracts.enums import Capability, Step
from vibesoar_db.models import StepProvider
from vibesoar_policy.config.connectors.active import use_connectors
from vibesoar_policy.config.connectors.compiled import CompiledConnectors
from vibesoar_policy.config.connectors.compiler import load_compiled
from vibesoar_worker.detection.service import DetectionService

GOLDEN = (
    Path(__file__).resolve().parents[4]
    / "packages"
    / "policy"
    / "tests"
    / "golden"
    / "connectors-2026-11.json"
)


def golden() -> CompiledConnectors:
    return load_compiled(GOLDEN.read_text(encoding="utf-8"))


def detected_by(provider: str) -> CompiledConnectors:
    version = golden()
    steps = {**version.providers[Capability.DETECTION], Step.DETECT: provider}
    return replace(version, providers={**version.providers, Capability.DETECTION: steps})


async def test_the_loaded_version_decides_and_reads_no_table() -> None:
    nothing_listens_so_a_table_read_fails = "postgresql+psycopg://knots@127.0.0.1:1/none"
    engine = create_async_engine(nothing_listens_so_a_table_read_fails)
    service = DetectionService(async_sessionmaker(engine), ConnectorRegistry())
    try:
        with use_connectors(detected_by("defender-xdr")):
            assert await service.provider() == "defender-xdr"
        with use_connectors(golden()):
            expected = golden().provider_for(Capability.DETECTION, Step.DETECT)
            assert await service.provider() == expected
    finally:
        await engine.dispose()


async def test_before_the_first_activation_the_row_then_the_default_decides(
    owner: async_sessionmaker[AsyncSession], sessions: async_sessionmaker[AsyncSession]
) -> None:
    async with owner() as session, session.begin():
        await session.merge(
            StepProvider(capability=Capability.DETECTION, step=Step.DETECT, provider="sentinel")
        )
    service = DetectionService(sessions, ConnectorRegistry())
    assert await service.provider() == "sentinel"
    with use_connectors(detected_by("defender-xdr")):
        assert await service.provider() == "defender-xdr", "the version wins over the row"
    async with owner() as session, session.begin():
        await session.execute(
            delete(StepProvider).where(
                StepProvider.capability == Capability.DETECTION, StepProvider.step == Step.DETECT
            )
        )
    assert await service.provider() == service.settings.default_provider
