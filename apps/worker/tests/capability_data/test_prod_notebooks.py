"""NB-037: ``GoldRuntime.prod_notebooks`` names the Gold notebooks PROD runs now, from the
runtime's own source (what a Gold canary runs)."""

from pathlib import Path
from typing import cast

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from vibesoar_contracts.enums import Capability
from vibesoar_worker.capability_data.catalog import GoldNotebook, StaticNotebooks
from vibesoar_worker.capability_data.runtime import GoldRuntime

ROOT = Path(__file__).resolve().parents[4]


async def test_the_prod_gold_notebooks_come_from_the_runtimes_source() -> None:
    data = (ROOT / "capabilities" / "sandbox" / "gold/gold.ipynb").read_bytes()
    notebook = GoldNotebook.load("sandbox/gold", 3, data)
    source = StaticNotebooks(gold=[notebook])
    runtime = GoldRuntime(source, cast(async_sessionmaker[AsyncSession], object()))
    found = await runtime.prod_notebooks()
    assert [(n.capability, n.version) for n in found] == [(Capability.SANDBOX, 3)]
    source.gold.clear()
    assert await runtime.prod_notebooks() == ()
