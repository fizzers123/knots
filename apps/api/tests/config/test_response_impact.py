"""FT-093 (FT-031's follow-up): the impact report of a ``response`` version shows what the
candidate would do differently over the stored playbook runs, next to the structural diff,
as the ``detection`` report replays its standing rules (FT-030 2b)."""

import uuid
from dataclasses import replace
from datetime import timedelta

import httpx
import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.config import response_impact
from vibesoar_api.config.response_impact import StoredStep, replay_lines
from vibesoar_contracts.config import ImpactArea, ImpactDirection
from vibesoar_contracts.enums import ActionRunStatus
from vibesoar_contracts.playbooks import PlaybookDefinition
from vibesoar_db import models as db
from vibesoar_db.rls import system_writes
from vibesoar_policy.config.response.compiled import CompiledResponse, PlaybookValues
from vibesoar_policy.config.response.compiler import baseline_documents, compile_baseline

from .conftest import JUSTIFICATION, NOW, Caller, Repo

PLAYBOOK = "credential-stealer-response"
BASE = compile_baseline()


def _with(**values: object) -> CompiledResponse:
    """The baseline with ``values`` changed for the credential stealer playbook."""
    shipped = BASE.values_for(PLAYBOOK)
    assert shipped is not None
    changed = PlaybookValues.of(PLAYBOOK, shipped.playbook_version, shipped.json_values() | values)
    return replace(BASE, playbooks={**BASE.playbooks, PLAYBOOK: changed})


def _without_playbook() -> CompiledResponse:
    return replace(BASE, playbooks={k: v for k, v in BASE.playbooks.items() if k != PLAYBOOK})


@pytest.fixture(scope="module")
def definitions() -> dict[str, PlaybookDefinition]:
    found = dict(response_impact.library())
    assert PLAYBOOK in found, "the worker's library is installed in the workspace"
    return found


def _steps(runs: int = 3, further: int = 6) -> list[StoredStep]:
    found: list[StoredStep] = []
    for _ in range(runs):
        found += [
            StoredStep(PLAYBOOK, 1, "isolate-device", "endpoint.isolate", 1),
            StoredStep(PLAYBOOK, 1, "block-c2-endpoints", "endpoint.block_ioc", 1),
            StoredStep(PLAYBOOK, 1, "isolate-other-devices", "endpoint.isolate", further),
        ]
    return found


def test_the_same_values_change_nothing(definitions: dict[str, PlaybookDefinition]) -> None:
    assert replay_lines(_steps(), definitions, BASE, BASE) == []


def test_a_lower_gate_stops_every_high_step(definitions: dict[str, PlaybookDefinition]) -> None:
    lines = replay_lines(_steps(), definitions, BASE, _with(approvalFromRisk="high"))
    found = {line.path: line for line in lines}
    gate = found[f"runs.{PLAYBOOK}.isolate-device.gate"]
    assert (gate.before, gate.after, gate.direction) == (
        "gated 0 of 3 runs",
        "gated 3 of 3 runs",
        ImpactDirection.NARROWER,
    )
    assert f"runs.{PLAYBOOK}.isolate-other-devices.gate" in found
    assert f"runs.{PLAYBOOK}.block-c2-endpoints.gate" not in found, "medium stays ungated"
    assert all(line.area is ImpactArea.PLAYBOOK_CONFIG for line in lines)


def test_a_higher_limit_needs_no_approval_up_to_the_ceiling(
    definitions: dict[str, PlaybookDefinition],
) -> None:
    """The action kind's ceiling (5) still decides: six devices stay over it."""
    lower = replay_lines(_steps(further=4), definitions, BASE, _with(furtherDevicesLimit=3))
    [line] = [x for x in lower if x.path.endswith(".limit")]
    assert line.path == f"runs.{PLAYBOOK}.isolate-other-devices.limit"
    assert (line.before, line.after, line.direction) == (
        "over the limit 0 of 3 runs",
        "over the limit 3 of 3 runs",
        ImpactDirection.NARROWER,
    )
    assert not [
        x
        for x in replay_lines(_steps(further=6), definitions, BASE, _with(furtherDevicesLimit=5))
        if x.path.endswith(".limit")
    ]


def test_rendered_values_that_differ_are_listed(definitions: dict[str, PlaybookDefinition]) -> None:
    lines = replay_lines(_steps(runs=2), definitions, BASE, _with(isolationType="Selective"))
    found = {line.path: line for line in lines}
    params = found[f"runs.{PLAYBOOK}.isolate-device.params"]
    assert (params.after, params.direction) == ("other values in 2 of 2 runs", ImpactDirection.BOTH)
    assert f"runs.{PLAYBOOK}.block-c2-endpoints.params" not in found, "renders the expiry only"


def test_values_removed_refuse_every_run(definitions: dict[str, PlaybookDefinition]) -> None:
    lines = replay_lines(_steps(runs=1), definitions, BASE, _without_playbook())
    refused = [line for line in lines if line.path.endswith(".refused")]
    assert {line.path for line in refused} == {
        f"runs.{PLAYBOOK}.isolate-device.refused",
        f"runs.{PLAYBOOK}.block-c2-endpoints.refused",
        f"runs.{PLAYBOOK}.isolate-other-devices.refused",
    }
    assert {line.direction for line in refused} == {ImpactDirection.NARROWER}


def test_unknown_playbooks_and_steps_are_left_out(
    definitions: dict[str, PlaybookDefinition],
) -> None:
    steps = [
        StoredStep("retired-playbook", 1, "isolate-device", "endpoint.isolate", 1),
        StoredStep(PLAYBOOK, 1, "no-such-step", "endpoint.isolate", 1),
    ]
    assert replay_lines(steps, definitions, BASE, _with(approvalFromRisk="high")) == []


def test_lines_name_ids_and_counts_only(definitions: dict[str, PlaybookDefinition]) -> None:
    lines = replay_lines(_steps(), definitions, BASE, _with(isolationType="Selective"))
    text = repr([line.model_dump() for line in lines])
    for value in ("Selective", "Full", "device:", "SEC-INC-"):
        assert value not in text


async def _run(session: AsyncSession, ticket_id: str, steps: list[tuple[str, str, int]]) -> None:
    """One stored run of the credential stealer playbook: its event and its action runs,
    and the run of the configured gate before a step, which is not a step of its own."""
    run_id = str(uuid.uuid4())
    async with system_writes(session):
        session.add(
            db.OutboxEvent(
                event_id=uuid.uuid4(),
                event_type="playbook.started",
                aggregate_type="playbook_run",
                aggregate_id=run_id,
                actor_id="lmeier",
                payload={
                    "ticketId": ticket_id,
                    "playbookId": PLAYBOOK,
                    "playbookVersion": 1,
                    "playbookRunId": run_id,
                },
                occurred_at=NOW - timedelta(days=1),
            )
        )
        for step_id, action_id, targets in steps:
            session.add(
                db.ActionRun(
                    action_id=action_id,
                    ticket_id=ticket_id,
                    params={},
                    targets=[f"device:laptop-zh-{n:04d}" for n in range(targets)],
                    status=ActionRunStatus.SUCCEEDED,
                    requested_by="lmeier",
                    idempotency_key=f"pb:{run_id}:{step_id}",
                    created_at=NOW - timedelta(days=1),
                )
            )
        session.add(
            db.ActionRun(
                action_id="playbook.approval_gate",
                ticket_id=ticket_id,
                params={},
                targets=[],
                status=ActionRunStatus.SUCCEEDED,
                requested_by="lmeier",
                idempotency_key=f"pb:{run_id}:isolate-device:gate",
                created_at=NOW - timedelta(days=1),
            )
        )
        await session.flush()


async def test_the_stored_runs_are_replayed(
    session: AsyncSession, client: httpx.AsyncClient, caller: Caller
) -> None:
    caller.use("lmeier")
    created = await client.post(
        "/tickets",
        json={
            "type": "incident",
            "title": "Credential stealer (FT-093 replay)",
            "priority": "high",
            "assignmentGroupId": "soc-l1",
        },
    )
    assert created.status_code == 201, created.text
    ticket_id = created.json()["id"]
    for _ in range(2):
        await _run(session, ticket_id, [("isolate-device", "endpoint.isolate", 1)])
    steps = await response_impact.stored_steps(session, NOW)
    assert steps == [StoredStep(PLAYBOOK, 1, "isolate-device", "endpoint.isolate", 1)] * 2
    lines = await response_impact.response_lines(session, BASE, _with(approvalFromRisk="high"), NOW)
    assert [(x.path, x.after) for x in lines] == [
        (f"runs.{PLAYBOOK}.isolate-device.gate", "gated 2 of 2 runs")
    ]
    assert await response_impact.stored_steps(session, NOW + timedelta(days=31)) == []


async def test_the_impact_report_of_a_deployed_version_holds_the_replay(
    session: AsyncSession, client: httpx.AsyncClient, caller: Caller, repo: Repo
) -> None:
    """Through the routes: admin1 deploys a version that gates every high step; its
    impact report lists the structural diff and then the stored runs it would stop."""
    caller.use("lmeier")
    created = await client.post(
        "/tickets",
        json={
            "type": "incident",
            "title": "Credential stealer (FT-093 report)",
            "priority": "high",
            "assignmentGroupId": "soc-l1",
        },
    )
    assert created.status_code == 201, created.text
    await _run(session, created.json()["id"], [("isolate-device", "endpoint.isolate", 1)])
    for name, data in baseline_documents().items():
        repo.write(f"config/response/{name}.yaml", data)
    repo.commit("config/response: version 1")
    path = repo.path / "config/response" / f"{PLAYBOOK}.yaml"
    text = path.read_text()
    assert "approvalFromRisk: critical" in text
    path.write_text(text.replace("approvalFromRisk: critical", "approvalFromRisk: high", 1))
    repo.commit("config/response: a person approves every high step")
    caller.use("admin1")
    synced = await client.post("/config/response/sync")
    assert synced.status_code == 200, synced.text
    [registered] = synced.json()["registered"]
    assert registered["status"] == "validated", registered
    number = registered["version"]
    detail = await client.get(f"/config/response/versions/{number}")
    deployed = await client.post(
        f"/config/response/versions/{number}/deploy-test",
        json={
            "commitSha": detail.json()["version"]["commitSha"],
            "justification": JUSTIFICATION,
            "note": "FT-093 test",
        },
    )
    assert deployed.status_code == 200, deployed.text
    report = await client.get(f"/config/response/versions/{number}/impact")
    assert report.status_code == 200, report.text
    paths = [line["path"] for line in report.json()["diff"]]
    assert any(not p.startswith("runs.") for p in paths), "the structural diff comes first"
    assert f"runs.{PLAYBOOK}.isolate-device.gate" in paths
    assert paths.index(f"runs.{PLAYBOOK}.isolate-device.gate") > 0
