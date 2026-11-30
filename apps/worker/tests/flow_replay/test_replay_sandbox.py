"""A recorded replay runs like a shadow run (LY-T2, LY-T3, LG9, LY-040): both versions in
the flow sandbox, in the PROD run environment (never a TEST tenant), with no lookups, the
candidate at the PROD version's classification cap, and nothing recorded or kept."""

import json
from dataclasses import dataclass, field

from vibesoar_contracts.content_tests import ShadowRunStatus
from vibesoar_contracts.enums import Classification
from vibesoar_contracts.flows import FlowVersionStatus, RunEnvironment
from vibesoar_worker.flows import replay
from vibesoar_worker.flows.lookups import LookupSource
from vibesoar_worker.flows.records import JsonObject
from vibesoar_worker.flows.runner import FlowRunner, RunOutcome
from vibesoar_worker.flows.sandbox import SandboxSettings
from vibesoar_worker.flows.shadow import ShadowSettings, candidate_limits, coarse
from vibesoar_worker.flows.store import VersionRef

from .conftest import (
    Repo,
    Sessions,
    hours_ago,
    now,
    outbox,
    prod_rows,
    recorded_run,
    register,
    seal,
    shadow_row,
    write_bronze,
    xdr_event,
)


@dataclass(frozen=True)
class Call:
    version: int
    environment: RunEnvironment
    items: int
    lookups: LookupSource | None
    record: bool
    cap: Classification | None
    sandbox: SandboxSettings | None


@dataclass
class WatchedRunner(FlowRunner):
    """The real runner, with every ``run`` call written down before it runs."""

    calls: list[Call] = field(default_factory=list)

    async def run(
        self,
        ref: VersionRef,
        environment: RunEnvironment,
        batch: list[JsonObject],
        *,
        parameters: JsonObject | None = None,
        lookups: LookupSource | None = None,
        record: bool = True,
        cap: Classification | None = None,
        sandbox: SandboxSettings | None = None,
    ) -> RunOutcome:
        self.calls.append(Call(ref.version, environment, len(batch), lookups, record, cap, sandbox))
        return await super().run(
            ref,
            environment,
            batch,
            parameters=parameters,
            lookups=lookups,
            record=record,
            cap=cap,
            sandbox=sandbox,
        )


def with_cap(raw: bytes, cap: str) -> bytes:
    """The notebook with ``metadata.knots.maxClassification`` set to ``cap``."""
    data = json.loads(raw)
    data["metadata"]["knots"]["maxClassification"] = cap
    return json.dumps(data, indent=1).encode()


async def test_a_replay_runs_both_versions_in_the_prod_sandbox_without_lookups_at_the_prod_cap(
    owner: Sessions, sessions: Sessions, repo: Repo
) -> None:
    """The candidate asks for more than PROD may: the replay holds it to PROD's cap. Each
    batch, oldest first, runs the PROD version as the reference, then the candidate.
    Nothing is recorded: no flow run, signal, entity, work item, activity or Bronze row."""
    repo.copy_flow()
    prod_commit = repo.commit("Defender XDR flow (PROD, internal lookups)")
    repo.notebook.write_bytes(with_cap(repo.notebook.read_bytes(), "confidential"))
    candidate_commit = repo.commit("Candidate asking for confidential lookups")
    await register(owner, repo, prod_commit, version=1, status=FlowVersionStatus.IN_PROD)
    candidate = await register(
        owner, repo, candidate_commit, version=2, status=FlowVersionStatus.IN_TEST
    )
    sizes = (3, 2)
    for index, (size, received) in enumerate(zip(sizes, (hours_ago(5), hours_ago(4)), strict=True)):
        events = [xdr_event(f"sandbox-{index}-{n}", hours_ago(6)) for n in range(size)]
        await write_bronze(sessions, events, received)
    await seal(sessions, hours_ago(5))
    runner = WatchedRunner(sessions, repo.repository(), SandboxSettings(), shadow=False)
    started = now()
    run_id = await recorded_run(
        owner, candidate, prod_version=1, window=(hours_ago(6), started), started_at=started
    )
    before = await prod_rows(owner)

    status = await replay.replay_shadow(runner, run_id)

    assert status is ShadowRunStatus.COMPLETED
    limits = candidate_limits(runner, ShadowSettings())
    reference_then_candidate_per_batch = [(1, 3), (2, 3), (1, 2), (2, 2)]
    assert [(c.version, c.items) for c in runner.calls] == reference_then_candidate_per_batch
    for call in runner.calls:
        assert call.environment is RunEnvironment.PROD, "never a TEST tenant or scenario"
        assert call.lookups is None, "no lookups on a replay"
        assert call.record is False, "never a flow run row, never PROD's in-flight count"
        assert call.sandbox == limits, "in the sandbox with the shadow run's own limits"
    reference = [c.cap for c in runner.calls if c.version == 1]
    held = [c.cap for c in runner.calls if c.version == 2]
    assert reference == [None, None], "PROD at its own cap"
    assert held == [Classification.INTERNAL] * 2, "the candidate at PROD's cap, not its own"
    assert await prod_rows(owner) == before
    row = await shadow_row(owner, run_id)
    assert (row.batches, row.changed, row.new, row.missing) == (2, 0, 0, 0)
    assert row.same == coarse(5), "counts only, published coarse"
    [finished] = await outbox(owner, "flow.replay_finished")
    assert (finished["batchesRead"], finished["itemsReplayed"]) == (2, 5)
