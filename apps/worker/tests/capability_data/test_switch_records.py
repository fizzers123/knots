"""NB-080: a capability switch to Gold counts only with its own ``capability.switched``
record (``vibesoar_db.capability_switches``).

``app_rw`` can insert a passing equivalence run and a ``gold`` switch row whose values
satisfy the database's check (a run of another person within 24 hours) without the API's
gate, its four eyes or its audit record. Every consumer read the newest row and moved to
Gold. Now the newest ``gold`` row without its own event reads as ``legacy``; a ``legacy``
row needs none (the way back is one person by design)."""

import uuid
from datetime import UTC, datetime, timedelta
from typing import Final

from vibesoar_contracts.enums import Capability
from vibesoar_contracts.notebooks import CapabilitySwitchMode, EquivalenceRunStatus
from vibesoar_db import capability_switches as switches
from vibesoar_db import models as db
from vibesoar_worker.capability_data.runtime import SwitchGate, switch_mode

from .conftest import Sessions

CAPABILITY: Final = Capability.SANDBOX
JUSTIFICATION: Final = "NB-080 test: a switch row without its record (fictional)."


async def _run(owner: Sessions) -> uuid.UUID:
    run = uuid.uuid4()
    now = datetime.now(UTC)
    async with owner() as session, session.begin():
        session.add(
            db.GoldEquivalenceRunRow(
                id=run,
                capability=CAPABILITY,
                gold_version=1,
                requested_by="admin1",
                justification=JUSTIFICATION,
                started_at=now - timedelta(seconds=5),
                ended_at=now - timedelta(seconds=1),
                status=EquivalenceRunStatus.PASSED,
                consumers=["x"],
                compared=1,
            )
        )
    return run


def _gold(run: uuid.UUID, by: str = "admin2") -> db.CapabilitySwitchRow:
    return db.CapabilitySwitchRow(
        id=uuid.uuid4(),
        capability=CAPABILITY,
        mode=CapabilitySwitchMode.GOLD,
        gold_version=1,
        equivalence_run_id=run,
        justification=JUSTIFICATION,
        switched_by=by,
        switched_at=datetime.now(UTC),
    )


async def _forge_the_row_alone_as_app_rw(sessions: Sessions, run: uuid.UUID) -> None:
    """The worker's sessions (``app_rw``, system scope) add the row alone, which the
    database's check accepts."""
    async with sessions() as session, session.begin():
        session.add(_gold(run))


async def _forge_a_record_by_another_person(owner: Sessions, run: uuid.UUID) -> None:
    """A record of another row, or by another person, is not this row's record."""
    forged = _gold(run)
    async with owner() as session, session.begin():
        session.add(forged)
        await session.flush()
        other = switches.switched_event(forged)
        other.actor_id = "admin1"
        session.add(other)


async def _switch_as_the_api(owner: Sessions, run: uuid.UUID) -> None:
    """The row and its own event in one transaction."""
    async with owner() as session, session.begin():
        await switches.add_recorded(session, _gold(run))


async def _switch_back_without_a_record(owner: Sessions) -> None:
    """The way back needs no record: a legacy row is safe by design."""
    async with owner() as session, session.begin():
        session.add(
            db.CapabilitySwitchRow(
                id=uuid.uuid4(),
                capability=CAPABILITY,
                mode=CapabilitySwitchMode.LEGACY,
                justification=JUSTIFICATION,
                switched_by="admin2",
                switched_at=datetime.now(UTC),
            )
        )


async def test_a_gold_row_without_its_own_record_reads_legacy(
    sessions: Sessions, owner: Sessions
) -> None:
    gate = SwitchGate(sessions)
    run = await _run(owner)
    await _forge_the_row_alone_as_app_rw(sessions, run)
    assert await switch_mode(sessions, CAPABILITY) is CapabilitySwitchMode.LEGACY
    assert not await gate.open(frozenset({CAPABILITY}))

    await _forge_a_record_by_another_person(owner, run)
    assert await switch_mode(sessions, CAPABILITY) is CapabilitySwitchMode.LEGACY

    await _switch_as_the_api(owner, run)
    assert await switch_mode(sessions, CAPABILITY) is CapabilitySwitchMode.GOLD
    assert await gate.open(frozenset({CAPABILITY}))

    await _switch_back_without_a_record(owner)
    assert await switch_mode(sessions, CAPABILITY) is CapabilitySwitchMode.LEGACY
    assert not await gate.open(frozenset({CAPABILITY}))
