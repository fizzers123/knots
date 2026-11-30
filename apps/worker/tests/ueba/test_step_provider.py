"""FT-061 contract 3, its own tests (FT-062): UEBA's ``detect`` provider is the loaded
``connectors`` version's; before the domain's first activation the ``step_providers`` row
decides, else ``builtin``."""

from dataclasses import replace
from pathlib import Path

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from vibesoar_contracts.enums import Capability, Step
from vibesoar_db import models as db
from vibesoar_policy.config.connectors.active import use_connectors
from vibesoar_policy.config.connectors.compiled import CompiledConnectors
from vibesoar_policy.config.connectors.compiler import load_compiled
from vibesoar_worker.ueba.service import BUILTIN_PROVIDER, resolve_provider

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


NOTHING_LISTENS = "postgresql+psycopg://knots@127.0.0.1:1/none"
"""Nothing listens on port 1: a read of ``step_providers`` would fail the test."""


def detected_by(provider: str) -> CompiledConnectors:
    version = golden()
    steps = {**version.providers[Capability.UEBA], Step.DETECT: provider}
    return replace(version, providers={**version.providers, Capability.UEBA: steps})


async def test_the_loaded_version_decides_and_reads_no_table() -> None:
    engine = create_async_engine(NOTHING_LISTENS)
    try:
        async with AsyncSession(engine) as session:
            with use_connectors(detected_by("entra-id-protection")):
                assert await resolve_provider(session) == "entra-id-protection"
            with use_connectors(golden()):
                expected = golden().provider_for(Capability.UEBA, Step.DETECT)
                assert await resolve_provider(session) == expected
    finally:
        await engine.dispose()


async def test_before_the_first_activation_the_row_then_builtin_decides(
    sessions: async_sessionmaker[AsyncSession],
) -> None:
    async with sessions() as session:
        assert await resolve_provider(session) == BUILTIN_PROVIDER, "no row (the fixture)"
    async with sessions() as session, session.begin():
        session.add(
            db.StepProvider(capability=Capability.UEBA, step=Step.DETECT, provider="sentinel-ueba")
        )
    async with sessions() as session:
        assert await resolve_provider(session) == "sentinel-ueba"
        with use_connectors(detected_by("entra-id-protection")):
            assert await resolve_provider(session) == "entra-id-protection", "the version wins"
