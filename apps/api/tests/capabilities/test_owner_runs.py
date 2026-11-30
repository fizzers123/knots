"""The owner section's reading of the gated activations without a database (FT-011): the
activations and the directory are given, the files come from a throwaway git repository
and shipped folder through the gate's own ``owners.owner_at``. The database states are in
``test_owner.py``."""

import uuid
from datetime import timedelta
from pathlib import Path

import pytest
from knots.repository import LocalGitRepository
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.capabilities import owner as owner_module
from vibesoar_api.notebooks import owners
from vibesoar_api.notebooks.settings import NotebookSettings
from vibesoar_contracts.connector_content import ConnectorActivationKind
from vibesoar_contracts.enums import Capability
from vibesoar_contracts.notebooks import MAX_OWNER_HISTORY, CapabilityOwner

from .conftest import NOW
from .test_owner import ACT, MISSING_COMMIT, OWNER_GROUP, Repo, manifest

GROUPS = {
    "soc-l1": ("SOC L1", Capability.DETECTION),
    "soc-l2": ("SOC L2", Capability.DETECTION),
    "insider-risk": ("Insider Risk", Capability.UEBA),
}


def _activation(
    number: int, commit: str | None, kind: ConnectorActivationKind, by: str = "admin2"
) -> owners.GatedActivation:
    return owners.GatedActivation(
        connector_id=ACT,
        kind=kind,
        version_id=uuid.uuid4(),
        version=number,
        commit_sha=commit,
        activated_by=by,
        activated_at=NOW - timedelta(hours=100 - number),
    )


@pytest.fixture
def git(tmp_path: Path) -> Repo:
    path = tmp_path / "repo"
    path.mkdir()
    repo = Repo(path)
    repo.git("init", "-q", "-b", "main")
    repo.declare(OWNER_GROUP, "capabilities: detection")
    return repo


@pytest.fixture
def shipped(tmp_path: Path) -> Path:
    path = tmp_path / "shipped" / "capabilities"
    (path / "detection").mkdir(parents=True)
    (path / "detection" / "capability.yaml").write_bytes(manifest(OWNER_GROUP))
    return path


async def _read(
    monkeypatch: pytest.MonkeyPatch,
    git: Repo,
    shipped: Path,
    newest_first: list[owners.GatedActivation],
    approvers: dict[str, list[str]] | None = None,
) -> CapabilityOwner:
    async def activations(
        _session: AsyncSession, _capability: Capability, *, limit: int = 1
    ) -> list[owners.GatedActivation]:
        return newest_first[:limit]

    async def directory(_session: AsyncSession, configured: str) -> owner_module.Directory:
        return owner_module.Directory(groups=GROUPS, configured=configured)

    async def approvals(_session: AsyncSession, _activations: object) -> dict[str, list[str]]:
        return approvers or {}

    monkeypatch.setattr(owners, "gated_activations", activations)
    monkeypatch.setattr(owner_module, "directory", directory)
    monkeypatch.setattr(owner_module, "_approvers", approvals)
    return await owner_module.capability_owner(
        AsyncSession(),
        LocalGitRepository(git.path, branch="main"),
        NotebookSettings(baseline_dir=shipped),
        OWNER_GROUP,
        Capability.DETECTION,
    )


async def test_each_change_is_the_oldest_activation_of_its_run(
    monkeypatch: pytest.MonkeyPatch, git: Repo, shipped: Path
) -> None:
    """The head declares the owner in force, so none is pending."""
    to_soc = git.declare("soc-l2", "to the SOC")
    again = git.declare("soc-l2", "an Act change")
    back = git.declare(OWNER_GROUP, "back to the CISO office")
    moved = _activation(2, to_soc, ConnectorActivationKind.PROMOTE)
    newest = [
        _activation(4, back, ConnectorActivationKind.PROMOTE, by="admin3"),
        _activation(3, again, ConnectorActivationKind.UPGRADE),
        moved,
        _activation(1, None, ConnectorActivationKind.BASELINE, by="knots"),
    ]
    found = await _read(monkeypatch, git, shipped, newest, {str(moved.version_id): ["sbrunner"]})
    assert [(c.version, c.team.group_id if c.team else None) for c in found.history] == [
        (4, OWNER_GROUP),
        (2, "soc-l2"),
        (1, OWNER_GROUP),
    ]
    assert found.history[1].approver_ids == ["sbrunner"]
    assert found.history[1].commit_sha == to_soc
    assert found.in_force == found.history[0]
    assert found.in_force.activated_by == "admin3"
    assert found.pending is None
    assert not found.history_truncated


async def test_the_page_and_the_gate_agree(
    monkeypatch: pytest.MonkeyPatch, git: Repo, shipped: Path
) -> None:
    for commit, expected in (
        (git.declare("soc-l2", "to the SOC"), "soc-l2"),
        (MISSING_COMMIT, None),
        (git.declare(None, "before NB-093"), OWNER_GROUP),
        (None, OWNER_GROUP),
    ):
        kind = (
            ConnectorActivationKind.BASELINE if commit is None else ConnectorActivationKind.PROMOTE
        )
        found = await _read(monkeypatch, git, shipped, [_activation(2, commit, kind)])
        gate = await owners.in_force(
            AsyncSession(),
            LocalGitRepository(git.path, branch="main"),
            NotebookSettings(baseline_dir=shipped),
            OWNER_GROUP,
            Capability.DETECTION,
        )
        assert gate == expected
        assert (found.in_force.team.group_id if found.in_force.team else None) == gate


async def test_a_long_history_is_cut_and_says_so(
    monkeypatch: pytest.MonkeyPatch, git: Repo, shipped: Path
) -> None:
    soc = git.declare("soc-l2", "to the SOC")
    ciso = git.declare(OWNER_GROUP, "back")
    newest = [
        _activation(n, soc if n % 2 else ciso, ConnectorActivationKind.PROMOTE)
        for n in range(MAX_OWNER_HISTORY + 5, 1, -1)
    ]
    found = await _read(monkeypatch, git, shipped, newest)
    assert len(found.history) == MAX_OWNER_HISTORY
    assert found.history_truncated


async def test_the_pending_owner_is_the_heads_and_is_known_by_o2(
    monkeypatch: pytest.MonkeyPatch, git: Repo, shipped: Path
) -> None:
    """Nothing is activated, so the shipped release is in force."""
    head = git.declare("soc-l1", "to the SOC L1")
    found = await _read(monkeypatch, git, shipped, [])
    assert found.in_force.kind is None
    assert found.pending is not None
    assert found.pending.commit_sha == head
    assert found.pending.team.model_dump() == {
        "groupId": "soc-l1",
        "name": "SOC L1",
        "known": True,
    }
    git.declare("insider-risk", "to UEBA's team")
    found = await _read(monkeypatch, git, shipped, [])
    assert found.pending is not None
    assert not found.pending.team.known
