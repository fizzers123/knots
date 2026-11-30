"""FT-031 with the database: the started event, the configured gate and a run that keeps
its configuration. Skipped without a reachable PostgreSQL, like every test here."""

import dataclasses
import uuid
from collections.abc import Mapping

from pydantic import JsonValue
from sqlalchemy import select

from vibesoar_contracts.playbooks import PlaybookRunStatus, PlaybookStart, StepStatus
from vibesoar_db import models as db
from vibesoar_policy.config.response.compiled import PlaybookValues
from vibesoar_worker.playbooks import (
    APPROVAL_GATE,
    PlaybookEngine,
    PlaybookLibrary,
    ResponseInForce,
    load_playbook,
)

from .conftest import (
    APPROVER,
    CREDENTIAL_STEALER_INPUTS,
    DEVICE,
    INCIDENT,
    STARTER,
    World,
    response_v1,
)

GATED = """
id: gated
version: 1
title: Gated
appliesTo: [incident]
inputs:
  - {name: deviceIds, title: Devices, type: entity_ids}
configuration:
  schema:
    type: object
    additionalProperties: false
    required: [approvalFromRisk]
    properties:
      approvalFromRisk: {enum: [low, medium, high, critical]}
steps:
  - id: isolate
    type: action
    title: Isolate the devices
    actionId: fake.isolate_device
    params: {deviceIds: "{{ inputs.deviceIds }}"}
"""


def _response(version: int, *values: PlaybookValues) -> ResponseInForce:
    compiled = response_v1().with_values(*values)
    return ResponseInForce(version, compiled.sha256(), compiled)


def _stealer(isolation: str, days: int) -> PlaybookValues:
    values: Mapping[str, JsonValue] = {
        "isolationType": isolation,
        "iocExpirationDays": days,
        "furtherDevicesLimit": 5,
        "approvalFromRisk": "critical",
        "excludedServiceTiers": [],
    }
    return PlaybookValues.of("credential-stealer-response", 1, values)


def _engine(world: World, response: ResponseInForce, *extra: str) -> PlaybookEngine:
    library = PlaybookLibrary([*world.engine.library, *(load_playbook(t) for t in extra)])
    return PlaybookEngine(world.service, world.sessions, library, response=lambda: response)


async def test_playbook_started_carries_the_response_version_and_config_hash(
    world: World,
) -> None:
    """The started event carries hashes and ids, never the values."""
    response = _response(4, _stealer("Full", 90))
    engine = _engine(world, response)
    run = await engine.start(
        INCIDENT,
        PlaybookStart(
            playbook_id="credential-stealer-response",
            inputs=CREDENTIAL_STEALER_INPUTS,
            idempotency_key=f"started-{uuid.uuid4()}",
        ),
        started_by=STARTER,
    )
    assert run.configuration is not None
    async with world.sessions() as session:
        started = await session.scalar(
            select(db.OutboxEvent).where(
                db.OutboxEvent.aggregate_id == run.id,
                db.OutboxEvent.event_type == "playbook.started",
            )
        )
    assert started is not None
    assert started.payload["responseVersion"] == 4
    assert started.payload["configSha256"] == run.configuration.config_sha256
    assert "isolationType" not in str(started.payload)


async def test_a_run_keeps_the_configuration_it_started_with(world: World) -> None:
    started_with = _engine(world, _response(2, _stealer("Selective", 30)))
    later = _engine(world, _response(3, _stealer("Full", 90)))
    run = await started_with.start(
        INCIDENT,
        PlaybookStart(
            playbook_id="credential-stealer-response",
            inputs=CREDENTIAL_STEALER_INPUTS,
            idempotency_key=f"keeps-{uuid.uuid4()}",
        ),
        started_by=STARTER,
    )
    assert run.configuration is not None
    assert run.configuration.response_version == 2
    finished = await dataclasses.replace(world, engine=later).drive(run)
    assert finished.status is PlaybookRunStatus.SUCCEEDED
    assert finished.configuration == run.configuration
    by_key = {r.idempotency_key.rsplit(":", 1)[-1]: r for r in await world.action_runs(run)}
    assert by_key["isolate-device"].params["isolationType"] == "Selective"
    assert by_key["block-c2-endpoints"].params["expirationDays"] == 30


async def test_approval_from_risk_puts_a_gate_before_the_step(world: World) -> None:
    gate = PlaybookValues.of("gated", 1, {"approvalFromRisk": "medium"})
    engine = _engine(world, _response(5, gate), GATED)
    run = await engine.start(
        INCIDENT,
        PlaybookStart(
            playbook_id="gated",
            inputs={"deviceIds": [DEVICE]},
            idempotency_key=f"gated-{uuid.uuid4()}",
        ),
        started_by=STARTER,
    )
    assert run.status is PlaybookRunStatus.WAITING_FOR_APPROVAL
    step = run.steps[0]
    assert step.status is StepStatus.WAITING_FOR_APPROVAL
    rows = await world.action_runs(run)
    assert [r.action_id for r in rows] == [APPROVAL_GATE]
    assert rows[0].idempotency_key == f"pb:{run.id}:isolate:gate"
    assert step.action_run_id == str(rows[0].id)
    await world.approve_current(run, approver=APPROVER)
    await world.drain()
    run = await engine.advance(run.ref())
    rows = await world.action_runs(run)
    assert [r.action_id for r in rows] == [APPROVAL_GATE, "fake.isolate_device"]
    assert rows[1].idempotency_key == f"pb:{run.id}:isolate"
    without = _engine(
        world, _response(5, PlaybookValues.of("gated", 1, {"approvalFromRisk": "high"})), GATED
    )
    other = await without.start(
        INCIDENT,
        PlaybookStart(
            playbook_id="gated",
            inputs={"deviceIds": [DEVICE]},
            idempotency_key=f"ungated-{uuid.uuid4()}",
        ),
        started_by=STARTER,
    )
    assert [r.action_id for r in await world.action_runs(other)] == ["fake.isolate_device"]
