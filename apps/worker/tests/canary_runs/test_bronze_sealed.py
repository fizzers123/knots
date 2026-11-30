"""NB-024: the canary step ``bronze_sealed``. On notebooks the canary's injected item must
be sealed by the broker (step ``intake``) with the hash of what the canary injected, and
the intake must record its outcome ``emitted``. The seals and outcomes are written as the
broker and the intake write them (``BronzeSealWriter``, ``record_outcomes``)."""

import json
import uuid
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Final

from pydantic import JsonValue
from sqlalchemy import delete, update

from vibesoar_connector_sdk.broker.seal import SealCandidate, SealContext, SealReceipt
from vibesoar_connector_sdk.content import read_directory
from vibesoar_contracts.connector_content import ConnectorVersionOrigin, ConnectorVersionStatus
from vibesoar_contracts.content_tests import (
    CanaryRunStatus,
    CanaryStepName,
    CanaryStepStatus,
    CanaryTrigger,
)
from vibesoar_contracts.flows import FlowVersionStatus
from vibesoar_contracts.layers import BronzeOutcome, BronzeStep
from vibesoar_db import models as db
from vibesoar_db.rls import apply_system_scope
from vibesoar_layers.bronze import payload_sha256
from vibesoar_layers.sealing import BronzeSealWriter, ItemOutcome, record_outcomes
from vibesoar_worker.canary import sealed
from vibesoar_worker.canary.sealed import NOTEBOOKS, NOTEBOOKS_BASELINE, bronze_sealed
from vibesoar_worker.detection.store import signal_id

from .conftest import Sessions, World, add_flow_version
from .test_canary import definition

ROOT: Final = Path(__file__).resolve().parents[4]
SOURCE: Final = "defender-xdr"
STORAGE: Final = f"detection--bronze-{SOURCE}"
PASSED, FAILED, SKIPPED = (
    CanaryStepStatus.PASSED,
    CanaryStepStatus.FAILED,
    CanaryStepStatus.SKIPPED,
)


async def add_intake_notebook(
    owner: Sessions, status: ConnectorVersionStatus = ConnectorVersionStatus.IN_PROD
) -> None:
    """The source's intake notebook in PROD, stored as NB-015 stores it (a connector
    version chain ``<capability>--<stem>``)."""
    compilation = read_directory(ROOT / "connectors" / SOURCE).compile()
    now = datetime.now(UTC)
    async with owner() as session, session.begin():
        await session.execute(
            delete(db.ConnectorVersion).where(db.ConnectorVersion.connector_id == STORAGE)
        )
        session.add(
            db.ConnectorVersion(
                id=uuid.uuid4(),
                connector_id=STORAGE,
                version=1,
                origin=ConnectorVersionOrigin.BASELINE,
                content_sha256="d" * 64,
                compiled=json.loads(compilation.canonical_json),
                compiled_sha256=compilation.sha256,
                script_hashes=[],
                schema_version=1,
                reads_changed=False,
                actions_changed=False,
                owner_approval_required=False,
                status=ConnectorVersionStatus.IN_PROD,
                author_id="knots",
                contributor_ids=[],
                committed_at=now,
                synced_at=now,
            )
        )
        await session.flush()
        if status is not ConnectorVersionStatus.IN_PROD:
            await session.execute(
                update(db.ConnectorVersion)
                .where(db.ConnectorVersion.connector_id == STORAGE)
                .values(status=status)
            )


def payload(key: str) -> dict[str, JsonValue]:
    return {"id": key, "title": "KNOTS canary", "computerDnsName": "canary-ws-01.example"}


async def seal(
    sessions: Sessions, key: str, body: Mapping[str, JsonValue], *, step: BronzeStep
) -> SealReceipt:
    """As the broker: one item of a read, sealed in its own transaction."""
    writer = BronzeSealWriter(sessions, item_id=signal_id)
    async with sessions() as session, session.begin():
        await apply_system_scope(session)
        [receipt], _ = await writer.write(
            session,
            SealContext(SOURCE, "alerts", step, connector_version=1),
            [
                SealCandidate(
                    event_kind="alert",
                    occurred_at=datetime.now(UTC),
                    size=len(json.dumps(body)),
                    transport_id=key,
                    payload=body,
                )
            ],
        )
    return receipt


async def decide(sessions: Sessions, receipt: SealReceipt, outcome: BronzeOutcome) -> None:
    async with sessions() as session, session.begin():
        await apply_system_scope(session)
        await record_outcomes(
            session,
            [
                ItemOutcome(
                    receipt.received_at,
                    receipt.item_id,
                    outcome,
                    BronzeStep.BUILTIN,
                    reason="schema" if outcome is BronzeOutcome.REJECTED else None,
                )
            ],
        )


async def verdict(
    sessions: Sessions, expected: Mapping[uuid.UUID, str], mode: str = NOTEBOOKS
) -> sealed.SealedCheck:
    async with sessions() as session, session.begin():
        await apply_system_scope(session)
        return await bronze_sealed(session, SOURCE, expected, connector_source=mode)


def expecting(*keys: str) -> dict[uuid.UUID, str]:
    return {signal_id(SOURCE, k): payload_sha256(payload(k)) for k in keys}


async def test_skipped_unless_the_source_is_read_through_an_intake_notebook(
    owner: Sessions, sessions: Sessions
) -> None:
    key = f"canary-{uuid.uuid4()}"
    found = await verdict(sessions, expecting(key), "content")
    assert (found.status, found.message) == (SKIPPED, "source not read through a notebook")
    found = await verdict(sessions, expecting(key))
    assert (found.status, found.message) == (SKIPPED, "no intake notebook in PROD")
    await add_intake_notebook(owner, ConnectorVersionStatus.RETIRED)
    assert (await verdict(sessions, expecting(key))).status is SKIPPED
    found = await verdict(sessions, expecting(key), NOTEBOOKS_BASELINE)
    assert found.status is SKIPPED, "the baseline: on notebooks once an item was sealed"
    async with sessions() as session, session.begin():
        await apply_system_scope(session)
        none = await bronze_sealed(session, None, {}, connector_source=NOTEBOOKS)
    assert (none.status, none.message) == (SKIPPED, "no event")


async def test_a_sealed_item_with_its_hash_and_outcome_passes(
    owner: Sessions, sessions: Sessions
) -> None:
    await add_intake_notebook(owner)
    key = f"canary-{uuid.uuid4()}"
    receipt = await seal(sessions, key, payload(key), step=BronzeStep.INTAKE)
    assert receipt.item_id == signal_id(SOURCE, key)

    found = await verdict(sessions, expecting(key))
    assert (found.status, found.message) == (None, "awaiting outcome (1 of 1)")
    await decide(sessions, receipt, BronzeOutcome.EMITTED)
    found = await verdict(sessions, expecting(key))
    assert (found.status, found.message) == (PASSED, "1 item(s) sealed, hash ok, emitted")
    baseline = await verdict(sessions, expecting(key), NOTEBOOKS_BASELINE)
    assert baseline.status is PASSED


async def test_a_missing_or_wrong_seal_fails(owner: Sessions, sessions: Sessions) -> None:
    await add_intake_notebook(owner)
    missing, changed, shadow = (f"canary-{uuid.uuid4()}" for _ in range(3))
    found = await verdict(sessions, expecting(missing))
    assert (found.status, found.message) == (FAILED, "not sealed (0 of 1 item(s))")

    receipt = await seal(
        sessions, changed, {**payload(changed), "title": "x"}, step=BronzeStep.INTAKE
    )
    await decide(sessions, receipt, BronzeOutcome.EMITTED)
    found = await verdict(sessions, expecting(changed))
    assert (found.status, found.message) == (
        FAILED,
        "seal hash differs (1 item(s), fields: payload)",
    )

    await seal(sessions, shadow, payload(shadow), step=BronzeStep.SHADOW)
    found = await verdict(sessions, expecting(shadow))
    assert found.status is FAILED, "a candidate's shadow seal is not PROD's"


async def test_an_outcome_other_than_emitted_fails(owner: Sessions, sessions: Sessions) -> None:
    await add_intake_notebook(owner)
    key = f"canary-{uuid.uuid4()}"
    receipt = await seal(sessions, key, payload(key), step=BronzeStep.INTAKE)
    await decide(sessions, receipt, BronzeOutcome.IGNORED)
    found = await verdict(sessions, expecting(key))
    assert (found.status, found.message) == (FAILED, "outcome ignored")


async def test_a_canary_on_notebooks_whose_intake_did_not_seal_fails_bronze_sealed(
    owner: Sessions, world: World
) -> None:
    """The legacy intake writes its own Bronze rows (steps ``flow`` or ``builtin``), never a
    broker seal: on notebooks that is a broken path and the canary says so."""
    await add_flow_version(owner, SOURCE, 1, status=FlowVersionStatus.IN_PROD)
    await add_intake_notebook(owner)
    world.runner.connector_source = NOTEBOOKS

    run = await world.runner.run(
        definition(SOURCE), CanaryTrigger.SCHEDULE, version=1, pump=world.pump
    )

    assert run.status is CanaryRunStatus.FAILED
    step = next(s for s in run.steps if s.name is CanaryStepName.BRONZE_SEALED)
    assert (step.status, step.message) == (FAILED, "not sealed (0 of 1 item(s))")
    recorded = next(s for s in run.steps if s.name is CanaryStepName.BRONZE_RECORDED)
    assert recorded.status is PASSED
