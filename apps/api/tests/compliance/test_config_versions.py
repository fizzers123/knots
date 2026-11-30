"""FT-050: the loaded ``compliance`` version decides, and a reporting clock that started
under an earlier version never gets a later due time; a correction to less time applies."""

import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import pytest
from fastapi import FastAPI
from pydantic import TypeAdapter
from sqlalchemy import select, text, update
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.compliance.catalog import get_catalog
from vibesoar_api.config import holds, store
from vibesoar_api.config.activation import ensure_baseline
from vibesoar_compliance.config.active import active_compliance, use_compliance
from vibesoar_compliance.config.compiled import CompiledCompliance
from vibesoar_compliance.config.compiler import baseline_documents, compile_compliance
from vibesoar_contracts.compliance import ReportingObligation
from vibesoar_contracts.config import (
    ConfigActivationKind,
    ConfigDomainId,
    ConfigVersionOrigin,
    ConfigVersionStatus,
)
from vibesoar_db import models as db

from .conftest import DISCOVERED, INCIDENT, Caller

OBLIGATIONS: TypeAdapter[list[ReportingObligation]] = TypeAdapter(list[ReportingObligation])
FINMA_INITIAL = "- { anchor: discovered, amount: 24, unit: hours }"
BASELINE_AT = datetime(2026, 10, 1, 6, 0, tzinfo=UTC)
AFTER_CREATION = datetime(2026, 10, 29, 10, tzinfo=UTC)
"""A promotion after the test's obligation was created."""
BEFORE_CREATION = datetime(2026, 10, 20, 10, tzinfo=UTC)
"""A promotion before the test's obligation was created."""
LIFE_CYCLE = (
    ConfigVersionStatus.VALIDATED,
    ConfigVersionStatus.IN_TEST,
    ConfigVersionStatus.IN_PROD,
)
"""The state machine of the table (its trigger), as the life cycle walks it."""


def _finma_initial(hours: int) -> CompiledCompliance:
    documents = baseline_documents()
    text = documents["regime-finma"].decode()
    new = FINMA_INITIAL.replace("24", str(hours))
    documents["regime-finma"] = text.replace(FINMA_INITIAL, new, 1).encode()
    return compile_compliance(documents)


async def _promote(session: AsyncSession, compiled: CompiledCompliance, at: datetime) -> None:
    """Version 2 of ``compliance`` in PROD from ``at``: the rows a promotion leaves."""
    await ensure_baseline(session, BASELINE_AT)
    first = await session.scalar(
        select(db.ConfigVersion.id).where(
            db.ConfigVersion.domain == ConfigDomainId.COMPLIANCE, db.ConfigVersion.version == 1
        )
    )
    assert first is not None, "the compliance baseline is activated on its own"
    await session.execute(
        update(db.ConfigVersion)
        .where(db.ConfigVersion.domain == ConfigDomainId.COMPLIANCE)
        .values(status=ConfigVersionStatus.RETIRED)
    )
    row = db.ConfigVersion(
        id=uuid.uuid4(),
        domain=ConfigDomainId.COMPLIANCE,
        version=2,
        origin=ConfigVersionOrigin.COMMIT,
        commit_sha="c" * 40,
        content_sha256="d" * 64,
        status=ConfigVersionStatus.DRAFT,
        author_id="admin1",
        contributor_ids=[],
        committed_at=at,
        synced_at=at,
        emergency=False,
    )
    session.add(row)
    await session.flush()
    for status in LIFE_CYCLE:
        row.status = status
        if status is ConfigVersionStatus.VALIDATED:
            row.compiled, row.compiled_sha256 = store.stored(compiled), compiled.sha256()
            row.schema_version = 1
        if status is ConfigVersionStatus.IN_TEST:
            row.deployed_by, row.deployed_at = "admin1", at
            row.justification = "FINMA initial report, the bank's reading after legal review."
        if status is ConfigVersionStatus.IN_PROD:
            row.promoted_by, row.promoted_at = "admin2", at
        await session.flush()
    session.add(
        db.ConfigActivation(
            id=uuid.uuid4(),
            domain=ConfigDomainId.COMPLIANCE,
            version_id=row.id,
            from_version_id=first,
            kind=ConfigActivationKind.PROMOTE,
            activated_by="admin2",
            activated_at=at,
        )
    )
    await session.flush()


@contextmanager
def _loaded(app: FastAPI, compiled: CompiledCompliance) -> Iterator[None]:
    """As the configuration runtime binds it for a request: the loaded version decides."""
    override = app.dependency_overrides.pop(get_catalog)
    try:
        with use_compliance(compiled):
            yield
    finally:
        app.dependency_overrides[get_catalog] = override


async def _finma_due(client: httpx.AsyncClient) -> dict[str, datetime | None]:
    response = await client.get(f"/tickets/{INCIDENT}/reporting")
    assert response.status_code == 200, response.text
    [finma] = [o for o in OBLIGATIONS.validate_python(response.json()) if o.regime_id == "finma"]
    return {d.rule_id: d.due_at for d in finma.deadlines}


def test_the_loaded_version_is_the_catalog() -> None:
    assert active_compliance() is None
    changed = _finma_initial(12)
    with use_compliance(changed):
        assert get_catalog().regimes["finma"] == changed.regimes["finma"]


async def test_a_longer_deadline_never_moves_a_running_clock_later(
    app: FastAPI, client: httpx.AsyncClient, session: AsyncSession
) -> None:
    longer = _finma_initial(48)
    await _promote(session, longer, AFTER_CREATION)
    with _loaded(app, longer):
        due = await _finma_due(client)
    assert due["initial"] == DISCOVERED + timedelta(hours=24), "started under version 1"
    assert due["full"] == DISCOVERED + timedelta(hours=72)


async def test_an_obligation_created_after_the_promotion_gets_the_new_deadline(
    app: FastAPI, client: httpx.AsyncClient, session: AsyncSession
) -> None:
    longer = _finma_initial(48)
    await _promote(session, longer, BEFORE_CREATION)
    with _loaded(app, longer):
        due = await _finma_due(client)
    assert due["initial"] == DISCOVERED + timedelta(hours=48)


async def test_a_correction_to_less_time_applies_to_a_running_clock(
    app: FastAPI, client: httpx.AsyncClient, session: AsyncSession
) -> None:
    shorter = _finma_initial(12)
    await _promote(session, shorter, AFTER_CREATION)
    with _loaded(app, shorter):
        due = await _finma_due(client)
    assert due["initial"] == DISCOVERED + timedelta(hours=12)


DRAFT = f"/tickets/{INCIDENT}/reporting/finma/drafts"


def _without_finma() -> CompiledCompliance:
    documents = baseline_documents()
    del documents["regime-finma"]
    return compile_compliance(documents)


async def _regimes(client: httpx.AsyncClient) -> dict[str, ReportingObligation]:
    response = await client.get(f"/tickets/{INCIDENT}/reporting")
    assert response.status_code == 200, response.text
    return {o.regime_id: o for o in OBLIGATIONS.validate_python(response.json())}


async def test_a_regime_a_later_version_dropped_keeps_its_running_clock(
    app: FastAPI, client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """FT-090, FT-R7: an obligation that started under FINMA keeps FINMA's clock after a
    version without FINMA is promoted, and the reporting officer still reports to it."""
    dropped = _without_finma()
    await _promote(session, dropped, AFTER_CREATION)
    caller.use("rkeller")
    with _loaded(app, dropped):
        found = await _regimes(client)
        draft = await client.post(DRAFT, json={"ruleId": "initial"})
    assert {"finma", "dora", "ch-isg"} <= set(found)
    due = {d.rule_id: d.due_at for d in found["finma"].deadlines}
    assert due["initial"] == DISCOVERED + timedelta(hours=24), "started under version 1"
    assert draft.status_code == 200, draft.text


async def test_a_dropped_regime_never_starts_for_a_later_obligation(
    app: FastAPI, client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    dropped = _without_finma()
    await _promote(session, dropped, BEFORE_CREATION)
    caller.use("rkeller")
    with _loaded(app, dropped):
        found = await _regimes(client)
        draft = await client.post(DRAFT, json={"ruleId": "initial"})
    assert "finma" not in found
    assert {"dora", "ch-isg"} <= set(found)
    assert draft.status_code == 404


async def test_an_earlier_version_that_does_not_verify_is_refused(
    app: FastAPI, client: httpx.AsyncClient, session: AsyncSession
) -> None:
    """SQL as the owner, past the insert-only trigger (CF-T7), stores another value under
    the old hash."""
    longer = _finma_initial(48)
    await _promote(session, longer, AFTER_CREATION)
    await session.execute(text("RESET ROLE"))
    await session.execute(text("SET LOCAL session_replication_role = replica"))
    await session.execute(
        update(db.ConfigVersion)
        .where(db.ConfigVersion.domain == ConfigDomainId.COMPLIANCE, db.ConfigVersion.version == 1)
        .values(compiled=store.stored(_finma_initial(72)))
    )
    await session.execute(text("SET LOCAL session_replication_role = origin"))
    await session.execute(text("SET LOCAL ROLE app_rw"))
    with _loaded(app, longer):
        response = await client.get(f"/tickets/{INCIDENT}/reporting")
    assert response.status_code == 409, response.text
    assert response.json()["details"]["reason"] == "hash_mismatch"


async def test_without_a_loaded_version_nothing_is_looked_up(
    client: httpx.AsyncClient, session: AsyncSession
) -> None:
    """The data directory decides, as before."""
    await _promote(session, _finma_initial(48), BEFORE_CREATION)
    due = await _finma_due(client)
    assert due["initial"] == DISCOVERED + timedelta(hours=24)


async def test_an_installations_own_data_directory_holds_the_baseline(
    session: AsyncSession, data_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("VIBESOAR_COMPLIANCE_DATA_DIR", str(data_dir))
    assert await holds.baseline_hold(session, ConfigDomainId.COMPLIANCE) is None, "a copy"
    finma = data_dir / "regimes" / "finma.yaml"
    finma.write_text(finma.read_text().replace("amount: 72", "amount: 48"))
    held = await holds.baseline_hold(session, ConfigDomainId.COMPLIANCE)
    assert held == holds.LEGACY_VALUES_DIFFER, "its own deadline keeps deciding"
    assert ConfigDomainId.COMPLIANCE not in await ensure_baseline(session, BASELINE_AT)
