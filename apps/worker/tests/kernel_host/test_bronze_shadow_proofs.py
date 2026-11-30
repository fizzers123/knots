"""NB-025: a requests candidate's read-only broker sends a non-``GET`` read only when the
candidate version's own read purity check proved it (CG7) and it is one of the
definition's own proof list; it never writes. The proof binds to exactly that version
row and its commit: a run of another version of the same notebook, of another commit,
failed, errored or unfinished proves nothing. Real sandboxed kernels on the mock world,
the worker's own ``ConnectorLoader.candidate_broker``; synthetic data only."""

import uuid
from collections.abc import AsyncIterator, Callable
from datetime import timedelta
from pathlib import Path

import httpx
import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

from vibesoar_connector_sdk.broker import BrokerRefusal, BrokerRefusedError, Inputs
from vibesoar_connector_sdk.secrets import DevFileSecretsProvider
from vibesoar_contracts.connector_content import (
    ConnectorRunStatus,
    ConnectorScenarioCheck,
    ConnectorVersionOrigin,
    ConnectorVersionStatus,
)
from vibesoar_db import models as db
from vibesoar_worker import connectors
from vibesoar_worker.connectors import shadow
from vibesoar_worker.connectors.replay import proven_names
from vibesoar_worker.connectors.shadow import ShadowRecorder, ShadowSettings
from vibesoar_worker.kernels.shadow import (
    CandidateRuntime,
    CandidateSpec,
    NotebookShadows,
    ShadowTickError,
    running_candidates,
)

from .conftest import Sessions, fast_settings, needs_sandbox, system
from .shadow_support import EGRESS, WORLD_URL, MemorySink, Notebook, native_world, write_folder
from .test_bronze_shadow_rows import STORAGE_ID, insert_versions

pytestmark = needs_sandbox

FORTIGATE = "fortigate"
KIND = "address_objects"
OTHER_COMMIT = "0" * 40


def loader(secrets_file: Path, product: httpx.AsyncBaseTransport) -> connectors.ConnectorLoader:
    """The worker's loader on the mock world (its ``candidate_broker`` is the one the
    notebook shadows get in PROD)."""
    return connectors.ConnectorLoader(
        DevFileSecretsProvider(secrets_file),
        source=connectors.ConnectorSource.CONTENT_BASELINE,
        base_url=WORLD_URL,
        egress=EGRESS,
        transport=product,
    )


@pytest.fixture
async def made() -> AsyncIterator[list[NotebookShadows]]:
    found: list[NotebookShadows] = []
    yield found
    for shadows in found:
        await shadows.aclose()
    shadow.install(None)


async def candidate(
    tmp_path: Path, made: list[NotebookShadows], proven: frozenset[str]
) -> CandidateRuntime:
    product, secrets_file = native_world(tmp_path)
    notebook: Notebook = write_folder(tmp_path / "candidate", FORTIGATE)[
        "bronze-fortigate-requests"
    ]
    shadows = NotebookShadows(
        ShadowRecorder(ShadowSettings(timeout_seconds=60.0)),
        brokers=loader(secrets_file, product).candidate_broker,
        sink=MemorySink(),
        settings=fast_settings(),
    )
    made.append(shadows)
    spec = CandidateSpec(uuid.uuid4(), uuid.uuid4(), notebook.spec(2), notebook.compiled, proven)
    await shadows.set_candidates([spec])
    runtime = shadows.runtime(spec.version_id)
    assert runtime is not None
    return runtime


async def test_a_proven_candidate_sends_its_post_query_and_is_compared(
    tmp_path: Path, made: list[NotebookShadows]
) -> None:
    runtime = await candidate(tmp_path, made, frozenset({"query"}))
    assert runtime.broker.read_only
    assert runtime.broker.proven("query")
    answered_records = await runtime.answer_records(KIND, {})
    assert answered_records
    compared = shadow.compare_records(answered_records, answered_records)
    assert (compared.same, compared.missing, compared.new) == (len(answered_records), 0, 0)


async def refusal_of(runtime: CandidateRuntime, name: str) -> BrokerRefusal | None:
    """The broker's own decision on sending ``name`` (``None``: it would send it)."""
    plan = runtime.spec.compiled.connector
    assert plan is not None
    try:
        await runtime.broker.reader().send(
            name, Inputs(params={}, query_kind=KIND), base_path=plan.base_path
        )
    except BrokerRefusedError as error:
        return error.code
    return None


@pytest.mark.parametrize("proven", [frozenset(), frozenset({"health"})])
async def test_without_its_proof_the_candidate_is_refused_read_not_proven(
    tmp_path: Path, made: list[NotebookShadows], proven: frozenset[str]
) -> None:
    """The candidate's tick fails (the port reports the refusal as ``invalid_response``)
    and counts as the candidate's error, never a compared poll."""
    runtime = await candidate(tmp_path, made, proven)
    assert not runtime.broker.proven("query")
    assert await refusal_of(runtime, "query") is BrokerRefusal.READ_NOT_PROVEN
    with pytest.raises(ShadowTickError) as refused:
        await runtime.answer_records(KIND, {})
    assert refused.value.code == "invalid_response"


async def test_a_proof_outside_the_definitions_own_list_is_refused(
    tmp_path: Path, made: list[NotebookShadows]
) -> None:
    """``action`` (a write of the source's connector definition) and ``health`` (a GET)
    are not in the requests notebook's proof list: never proven, whatever is claimed."""
    claimed = frozenset({"query", "action", "health", "invented"})
    runtime = await candidate(tmp_path, made, claimed)
    own = proven_names(runtime.spec.compiled)
    assert own == {"query"}
    assert {n for n in claimed if runtime.broker.proven(n)} == {"query"}
    assert runtime.broker.read_only
    assert await refusal_of(runtime, "query") is None


def test_the_candidate_broker_takes_its_proof_explicitly(tmp_path: Path) -> None:
    """The proof is the call's argument: an empty one proves nothing, a claimed one only
    what the definition's own list holds."""
    product, secrets_file = native_world(tmp_path)
    notebook = write_folder(tmp_path / "candidate", FORTIGATE)["bronze-fortigate-requests"]
    found = loader(secrets_file, product)
    assert not found.candidate_broker(notebook.compiled, frozenset()).proven("query")
    claimed = found.candidate_broker(notebook.compiled, frozenset({"query", "action"}))
    assert claimed.read_only
    assert claimed.proven("query")
    assert not claimed.proven("action")


async def test_a_candidate_never_writes(tmp_path: Path, made: list[NotebookShadows]) -> None:
    """Its definition has no write, and the source's write is not the candidate's to send,
    proof or not."""
    runtime = await candidate(tmp_path, made, frozenset({"query"}))
    assert runtime.broker.read_only
    assert "action" not in runtime.spec.compiled.requests
    assert await refusal_of(runtime, "action") is BrokerRefusal.UNKNOWN_REQUEST


async def purity_run(
    owner: Sessions,
    version_id: uuid.UUID,
    commit: str,
    status: ConnectorRunStatus,
    names: list[str],
) -> None:
    async with owner() as session, session.begin():
        now = (await session.execute(text("SELECT now()"))).scalar_one()
        failed = status is ConnectorRunStatus.FAILED
        session.add(
            db.ConnectorScenarioRun(
                id=uuid.uuid4(),
                version_id=version_id,
                commit_sha=commit,
                check=ConnectorScenarioCheck.READ_PURITY,
                request_names=names,
                action_ids=[],
                status=status,
                failures=(
                    [{"expectationId": "purity-query", "reason": "state_changed"}] if failed else []
                ),
                requested_by="admin1",
                started_at=now,
                finished_at=None if status is ConnectorRunStatus.RUNNING else now,
            )
        )


async def other_version(owner: Sessions, candidate_id: uuid.UUID) -> uuid.UUID:
    """Another version (3) of the same notebook, on another commit."""
    async with owner() as session, session.begin():
        found = await session.get(db.ConnectorVersion, candidate_id)
        assert found is not None
        now = (await session.execute(text("SELECT now()"))).scalar_one()
        other = db.ConnectorVersion(
            id=uuid.uuid4(),
            connector_id=STORAGE_ID,
            version=3,
            origin=ConnectorVersionOrigin.COMMIT,
            commit_sha=OTHER_COMMIT,
            content_sha256=found.content_sha256,
            compiled=found.compiled,
            compiled_sha256=found.compiled_sha256,
            script_hashes=[],
            schema_version=1,
            reads_changed=False,
            actions_changed=False,
            owner_approval_required=False,
            status=ConnectorVersionStatus.VALIDATED,
            author_id="admin1",
            contributor_ids=[],
            committed_at=now + timedelta(seconds=1),
            synced_at=now,
        )
        session.add(other)
        return other.id


async def proven_of(new_engine: Callable[[], AsyncEngine], version_id: uuid.UUID) -> frozenset[str]:
    async with system(new_engine())() as session:
        rows = {r.version_id: r for r in await running_candidates(session)}
    return rows[version_id].proven


async def test_only_a_finished_passed_run_of_exactly_this_version_and_commit_proves(
    tmp_path: Path, owner: Sessions, new_engine: Callable[[], AsyncEngine]
) -> None:
    """Failed, errored, still running, another commit, another version: nothing proven.
    Only the version's own passed run on its commit proves."""
    candidate_notebook = write_folder(tmp_path / "content" / "capabilities", "defender-xdr")[
        "bronze-defender-xdr"
    ]
    commit = "1" * 40
    _, candidate_id, _ = await insert_versions(owner, candidate_notebook, commit)
    assert await proven_of(new_engine, candidate_id) == frozenset()
    await purity_run(owner, candidate_id, commit, ConnectorRunStatus.FAILED, ["alerts_v2"])
    await purity_run(owner, candidate_id, commit, ConnectorRunStatus.ERROR, ["alerts_v2"])
    await purity_run(owner, candidate_id, commit, ConnectorRunStatus.RUNNING, ["alerts_v2"])
    await purity_run(owner, candidate_id, OTHER_COMMIT, ConnectorRunStatus.PASSED, ["alerts_v2"])
    other = await other_version(owner, candidate_id)
    await purity_run(owner, other, OTHER_COMMIT, ConnectorRunStatus.PASSED, ["alerts_v2"])
    assert await proven_of(new_engine, candidate_id) == frozenset()
    await purity_run(owner, candidate_id, commit, ConnectorRunStatus.PASSED, ["alerts_v2"])
    assert await proven_of(new_engine, candidate_id) == frozenset({"alerts_v2"})
