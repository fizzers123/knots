"""The owner team on Platform > Capabilities (FT-011, ADR 0024 O8): the owner in force as
the gate resolves it (``vibesoar_api.notebooks.owners.in_force``, asserted equal on every
state), how it came to be, a declared and pending owner, and the history. States: the
shipped release, a baseline, a promoted change of owner, a pending change, a missing and an
unknown owner. Read with the page's own access: deny by default.

The rows are inserted as the life cycle leaves them (versions, gated and ungated
activations, owner approvals); the files are in a throwaway git repository and a throwaway
shipped folder. All ids and names are fictional."""

import hashlib
import os
import subprocess
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path

import httpx
import pytest
from fastapi import FastAPI
from knots.repository import LocalGitRepository
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.connector_content.settings import (
    ConnectorContentSettings,
    get_connector_settings,
)
from vibesoar_api.flows.settings import FlowApiSettings, get_flow_settings
from vibesoar_api.notebooks import owners
from vibesoar_api.notebooks.settings import NotebookSettings, get_notebook_settings
from vibesoar_contracts.connector_content import (
    ConnectorActivationKind,
    ConnectorVersionOrigin,
    ConnectorVersionStatus,
)
from vibesoar_contracts.enums import ApprovalDecision, ApprovalSubjectType, Capability
from vibesoar_contracts.notebooks import CapabilityOwner, CapabilityPage
from vibesoar_db import models as db

from .conftest import NOW, AsOwner, Caller

OWNER_GROUP = "ciso-office"
DETECTION = Capability.DETECTION
ACT = "detection--act-defender-endpoint-endpoint-isolate"
REQUESTS = "detection--bronze-defender-endpoint-requests"
MISSING_COMMIT = "0123456789abcdef0123456789abcdef01234567"


def manifest(owner: str | None) -> bytes:
    line = "" if owner is None else f"ownerGroupId: {owner}\n"
    return (
        "schemaVersion: 1\ncapability: detection\n"
        f"{line}datasets: [alerts, detection_events, indicators]\n"
    ).encode()


@dataclass
class Repo:
    path: Path

    def git(self, *args: str) -> str:
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": str(self.path),
            "GIT_AUTHOR_NAME": "author",
            "GIT_AUTHOR_EMAIL": "admin1@privatbank.example",
            "GIT_COMMITTER_NAME": "author",
            "GIT_COMMITTER_EMAIL": "admin1@privatbank.example",
            "GIT_CONFIG_NOSYSTEM": "1",
        }
        done = subprocess.run(  # noqa: S603 - fixed argv
            ["git", "-C", str(self.path), *args],  # noqa: S607 - git from PATH
            capture_output=True,
            env=env,
            check=True,
        )
        return done.stdout.decode().strip()

    def declare(self, owner: str | None, message: str) -> str:
        """One commit whose ``capabilities/detection/capability.yaml`` declares ``owner``."""
        target = self.path / "capabilities" / "detection" / "capability.yaml"
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(manifest(owner))
        self.git("add", "-A")
        self.git("commit", "-q", "--allow-empty", "-m", message)
        return self.git("rev-parse", "HEAD")


@pytest.fixture
def repo(tmp_path: Path) -> Repo:
    path = tmp_path / "repo"
    path.mkdir()
    repo = Repo(path)
    repo.git("init", "-q", "-b", "main")
    repo.declare(OWNER_GROUP, "capabilities: detection")
    return repo


@pytest.fixture
def shipped(tmp_path: Path) -> Path:
    """The release's ``capabilities/`` with Detection's ``capability.yaml`` (ADR 0024 O7)."""
    path = tmp_path / "shipped" / "capabilities"
    (path / "detection").mkdir(parents=True)
    (path / "detection" / "capability.yaml").write_bytes(manifest(OWNER_GROUP))
    return path


@pytest.fixture
def owned(app: FastAPI, repo: Repo, shipped: Path) -> FastAPI:
    app.dependency_overrides[get_flow_settings] = lambda: FlowApiSettings(repository=repo.path)
    app.dependency_overrides[get_notebook_settings] = lambda: NotebookSettings(baseline_dir=shipped)
    app.dependency_overrides[get_connector_settings] = lambda: ConnectorContentSettings(
        owner_group=OWNER_GROUP
    )
    return app


async def _owner(client: httpx.AsyncClient, owned: FastAPI) -> CapabilityOwner:
    assert owned is not None
    response = await client.get("/capabilities/detection")
    assert response.status_code == 200, response.text
    return CapabilityPage.model_validate(response.json()).owner


async def _gate(session: AsyncSession, repo: Repo, shipped: Path) -> str | None:
    """The gate's own resolver, for the same state."""
    return await owners.in_force(
        session,
        LocalGitRepository(repo.path, branch="main"),
        NotebookSettings(baseline_dir=shipped),
        OWNER_GROUP,
        DETECTION,
    )


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


class Rows:
    """Versions and activations of Detection's request notebooks, minutes apart."""

    def __init__(self, session: AsyncSession) -> None:
        self.session = session
        self.minutes = 600
        self.numbers: dict[str, int] = {}
        self.current: dict[str, uuid.UUID] = {}

    def _at(self) -> datetime:
        self.minutes -= 10
        return NOW - timedelta(minutes=self.minutes)

    async def baseline(self, connector_id: str) -> uuid.UUID:
        at = self._at()
        compiled = {"id": connector_id, "version": 1}
        async with AsOwner(self.session) as s:
            row = db.ConnectorVersion(
                id=uuid.uuid4(),
                connector_id=connector_id,
                version=1,
                origin=ConnectorVersionOrigin.BASELINE,
                commit_sha=None,
                content_sha256=_sha(f"{connector_id} 1"),
                compiled=compiled,
                compiled_sha256=_sha(str(compiled)),
                script_hashes=[],
                schema_version=1,
                reads_changed=False,
                actions_changed=False,
                owner_approval_required=False,
                status=ConnectorVersionStatus.IN_PROD,
                author_id="knots",
                contributor_ids=[],
                committed_at=at,
                synced_at=at,
            )
            s.add(row)
            await s.flush()
            s.add(
                db.ConnectorActivation(
                    id=uuid.uuid4(),
                    connector_id=connector_id,
                    version_id=row.id,
                    kind=ConnectorActivationKind.BASELINE,
                    activated_by="knots",
                    activated_at=at,
                )
            )
        self.numbers[connector_id] = 1
        self.current[connector_id] = row.id
        return row.id

    async def activate(
        self,
        connector_id: str,
        commit: str,
        *,
        kind: ConnectorActivationKind = ConnectorActivationKind.PROMOTE,
        by: str = "admin1",
        approvers: tuple[str, ...] = (),
    ) -> int:
        """A new version at ``commit`` activated by ``by`` (from the current one)."""
        at = self._at()
        number = self.numbers[connector_id] + 1
        compiled = {"id": connector_id, "version": number}
        async with AsOwner(self.session) as s:
            row = db.ConnectorVersion(
                id=uuid.uuid4(),
                connector_id=connector_id,
                version=number,
                origin=ConnectorVersionOrigin.COMMIT,
                commit_sha=commit,
                content_sha256=_sha(f"{connector_id} {number}"),
                compiled=compiled,
                compiled_sha256=_sha(str(compiled)),
                script_hashes=[],
                schema_version=1,
                reads_changed=False,
                actions_changed=True,
                owner_approval_required=True,
                status=ConnectorVersionStatus.VALIDATED,
                author_id="admin1",
                contributor_ids=[],
                committed_at=at,
                synced_at=at,
            )
            s.add(row)
            await s.flush()
            for approver in approvers:
                s.add(
                    db.Approval(
                        id=uuid.uuid4(),
                        subject_type=ApprovalSubjectType.CONNECTOR_VERSION,
                        subject_id=str(row.id),
                        step=1,
                        requested_by="admin1",
                        approver_id=approver,
                        decision=ApprovalDecision.APPROVE,
                        decided_at=at,
                    )
                )
            s.add(
                db.ConnectorActivation(
                    id=uuid.uuid4(),
                    connector_id=connector_id,
                    version_id=row.id,
                    from_version_id=self.current[connector_id],
                    kind=kind,
                    activated_by=by,
                    activated_at=at,
                    reason="Bounded rollback after a degraded version."
                    if kind is not ConnectorActivationKind.PROMOTE
                    else None,
                )
            )
        self.numbers[connector_id] = number
        self.current[connector_id] = row.id
        return number


@pytest.fixture
def rows(session: AsyncSession) -> Rows:
    return Rows(session)


async def test_nothing_activated_reads_the_shipped_release(
    client: httpx.AsyncClient, owned: FastAPI, session: AsyncSession, repo: Repo, shipped: Path
) -> None:
    """The owner is an IdP group without a queue: no assignment group, so no name."""
    owner = await _owner(client, owned)
    assert owner.in_force.kind is None
    assert owner.in_force.team is not None
    assert owner.in_force.team.model_dump() == {
        "groupId": OWNER_GROUP,
        "name": None,
        "known": True,
    }
    assert owner.history == [owner.in_force]
    assert owner.pending is None
    assert await _gate(session, repo, shipped) == OWNER_GROUP


async def test_the_baseline_is_the_owner_in_force(
    client: httpx.AsyncClient,
    owned: FastAPI,
    session: AsyncSession,
    rows: Rows,
    repo: Repo,
    shipped: Path,
) -> None:
    """The run of one owner: its oldest activation put it in force."""
    await rows.baseline(REQUESTS)
    await rows.baseline(ACT)
    owner = await _owner(client, owned)
    change = owner.in_force
    assert change.kind is ConnectorActivationKind.BASELINE
    assert change.team is not None
    assert change.team.group_id == OWNER_GROUP
    assert change.notebook_id == "detection/bronze-defender-endpoint-requests"
    assert (change.version, change.commit_sha, change.activated_by) == (1, None, "knots")
    assert change.approver_ids == []
    assert owner.history == [change]
    assert owner.pending is None
    assert await _gate(session, repo, shipped) == OWNER_GROUP


async def test_a_promoted_change_of_owner_with_its_promotion(
    client: httpx.AsyncClient,
    owned: FastAPI,
    session: AsyncSession,
    rows: Rows,
    repo: Repo,
    shipped: Path,
) -> None:
    """Neither a later promotion with the same owner nor a rollback moves the owner."""
    await rows.baseline(ACT)
    moved = repo.declare("soc-l2", "detection: owned by the SOC (ADR 0024)")
    number = await rows.activate(ACT, moved, by="admin2", approvers=("sbrunner",))
    later = repo.declare("soc-l2", "detection: an Act change")
    await rows.activate(ACT, later, by="admin2", approvers=("sbrunner",))
    await rows.activate(
        ACT, repo.declare(OWNER_GROUP, "back"), kind=ConnectorActivationKind.ROLLBACK
    )
    repo.declare("soc-l2", "head declares the owner in force")

    owner = await _owner(client, owned)
    change = owner.in_force
    assert change.team is not None
    assert change.team.model_dump() == {"groupId": "soc-l2", "name": "SOC L2", "known": True}
    assert change.kind is ConnectorActivationKind.PROMOTE
    assert change.notebook_id == "detection/act-defender-endpoint-endpoint-isolate"
    assert (change.version, change.commit_sha) == (number, moved)
    assert (change.activated_by, change.approver_ids) == ("admin2", ["sbrunner"])
    assert change.activated_at is not None
    assert [c.team.group_id if c.team else None for c in owner.history] == [
        "soc-l2",
        OWNER_GROUP,
    ]
    assert owner.history[1].kind is ConnectorActivationKind.BASELINE
    assert owner.pending is None
    assert not owner.history_truncated
    assert await _gate(session, repo, shipped) == "soc-l2"


async def test_a_declared_owner_is_pending_until_a_promotion_carries_it(
    client: httpx.AsyncClient,
    owned: FastAPI,
    session: AsyncSession,
    rows: Rows,
    repo: Repo,
    shipped: Path,
) -> None:
    """Until then the gate's owner stays unchanged. A Silver or Gold change never moves the
    owner; only a promoted request notebook."""
    await rows.baseline(ACT)
    head = repo.declare("soc-l2", "detection: owned by the SOC (ADR 0024)")
    owner = await _owner(client, owned)
    assert owner.in_force.team is not None
    assert owner.in_force.team.group_id == OWNER_GROUP
    assert owner.pending is not None
    assert owner.pending.team.model_dump() == {
        "groupId": "soc-l2",
        "name": "SOC L2",
        "known": True,
    }
    assert owner.pending.commit_sha == head
    assert await _gate(session, repo, shipped) == OWNER_GROUP

    await rows.activate(ACT, head, by="admin2", approvers=("sbrunner",))
    owner = await _owner(client, owned)
    assert owner.in_force.team is not None
    assert owner.in_force.team.group_id == "soc-l2"
    assert owner.pending is None


async def test_a_pending_owner_outside_o2_is_shown_unknown(
    client: httpx.AsyncClient, owned: FastAPI, repo: Repo
) -> None:
    repo.declare("insider-risk", "detection: another capability's team")
    owner = await _owner(client, owned)
    assert owner.pending is not None
    assert owner.pending.team.model_dump() == {
        "groupId": "insider-risk",
        "name": "Insider Risk",
        "known": False,
    }


async def test_an_unreadable_owner_in_force_is_missing(
    client: httpx.AsyncClient,
    owned: FastAPI,
    session: AsyncSession,
    rows: Rows,
    repo: Repo,
    shipped: Path,
) -> None:
    """The newest gated activation's commit is not in the repository: the gate refuses
    ``owner_team_missing`` and the page says so, with the activation."""
    await rows.baseline(ACT)
    await rows.activate(ACT, MISSING_COMMIT, by="admin2", approvers=("sbrunner",))
    owner = await _owner(client, owned)
    assert owner.in_force.team is None
    assert owner.in_force.commit_sha == MISSING_COMMIT
    assert owner.in_force.kind is ConnectorActivationKind.PROMOTE
    assert owner.history[1].team is not None
    assert await _gate(session, repo, shipped) is None


async def test_a_file_without_an_owner_means_the_configured_group(
    client: httpx.AsyncClient,
    owned: FastAPI,
    session: AsyncSession,
    rows: Rows,
    repo: Repo,
    shipped: Path,
) -> None:
    """M1: written before NB-093, the configured owner group is in force. The head declares
    none, so no owner is pending."""
    await rows.baseline(ACT)
    await rows.activate(ACT, repo.declare(None, "an old manifest"), by="admin2")
    owner = await _owner(client, owned)
    assert owner.in_force.team is not None
    assert owner.in_force.team.group_id == OWNER_GROUP
    assert [c.kind for c in owner.history] == [ConnectorActivationKind.BASELINE]
    assert owner.pending is None
    assert await _gate(session, repo, shipped) == OWNER_GROUP


@pytest.mark.parametrize(
    ("group", "name"), [("insider-risk", "Insider Risk"), ("former-team", None)]
)
async def test_an_owner_in_force_outside_o2_is_unknown(
    client: httpx.AsyncClient,
    owned: FastAPI,
    session: AsyncSession,
    rows: Rows,
    repo: Repo,
    shipped: Path,
    group: str,
    name: str | None,
) -> None:
    """Another capability's group, or a group that is no assignment group (deleted): the
    gate refuses ``owner_team_unknown``."""
    await rows.baseline(ACT)
    await rows.activate(ACT, repo.declare(group, "an owner outside O2"), by="admin2")
    owner = await _owner(client, owned)
    assert owner.in_force.team is not None
    assert owner.in_force.team.model_dump() == {"groupId": group, "name": name, "known": False}
    assert await _gate(session, repo, shipped) == group


async def test_an_unreadable_repository_keeps_the_page(
    client: httpx.AsyncClient, owned: FastAPI, tmp_path: Path
) -> None:
    """No repository: the shipped owner shows, no pending owner, never an error."""
    owned.dependency_overrides[get_flow_settings] = lambda: FlowApiSettings(
        repository=tmp_path / "nowhere"
    )
    owner = await _owner(client, owned)
    assert owner.in_force.team is not None
    assert owner.in_force.team.group_id == OWNER_GROUP
    assert owner.pending is None


@pytest.mark.parametrize(
    ("who", "status"),
    [("admin1", 200), ("slead", 200), ("aweber", 200), ("rkeller", 403), ("sbrunner", 403)],
)
async def test_the_owner_has_the_readers_of_the_page(
    client: httpx.AsyncClient, owned: FastAPI, caller: Caller, who: str, status: int
) -> None:
    """Deny by default: the owner is part of the page, never a route of its own. An
    approver of the owner team does not read the page (``capability.read``)."""
    assert owned is not None
    caller.use(who)
    response = await client.get("/capabilities/detection")
    assert response.status_code == status, response.text
    if status == 200:
        assert response.json()["owner"]["inForce"]["team"]["groupId"] == OWNER_GROUP
    else:
        assert "owner" not in response.json()
        assert response.json()["details"]["reason"] == "no_rule"
