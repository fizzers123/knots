"""Proposals of the matrix editor with the switch on (CF-031): validated before anything is
written, committed as the signed-in admin by ``knots-api``, synced into a version that
enters the life cycle like any commit, one audit record per proposal, deny by default."""

import httpx
import pytest
from fastapi import FastAPI
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.activity.ratelimit import RateLimiter
from vibesoar_api.config_editor.routes import LIMITER_KEY, PROPOSE
from vibesoar_api.config_editor.writer import STATE_KEY, EditorOn, Written
from vibesoar_api.flows.settings import FlowApiSettings
from vibesoar_contracts.config import (
    AUDIT_CHANGE_PROPOSED,
    AUDIT_VERSIONS_SYNCED,
    ConfigProposalOutcome,
    ConfigProposalResult,
    ConfigVersionStatus,
)
from vibesoar_db import models as db

from .conftest import (
    JUSTIFICATION,
    Caller,
    Repo,
    outbox_count,
    outbox_since,
    records_and_notes,
)

HR_BEFORE = "grantedToTeams: []"
HR_AFTER = "grantedToTeams: [insider-risk]"
ATTRIBUTES = "config/rbac/attributes.yaml"
ROLES = "config/rbac/roles.yaml"
MESSAGE = "Grant need-to-know hr to Insider Risk (C14)"


async def _base(client: httpx.AsyncClient, repo: Repo) -> str:
    """``config/rbac/`` with the sample suites committed in git and synced (version 2)."""
    repo.baseline()
    head = repo.commit("RBAC in git")
    response = await client.post("/config/rbac/sync")
    assert response.status_code == 200, response.text
    return head


def _text(repo: Repo, path: str) -> str:
    return (repo.path / path).read_text()


def _body(base: str, documents: dict[str, str], message: str = MESSAGE) -> dict[str, object]:
    return {
        "baseCommitSha": base,
        "documents": [{"path": p, "text": t} for p, t in documents.items()],
        "commitMessage": message,
    }


def _hr(repo: Repo) -> str:
    before = _text(repo, ATTRIBUTES)
    assert HR_BEFORE in before
    return before.replace(HR_BEFORE, HR_AFTER, 1)


async def test_a_proposal_is_committed_as_the_admin_and_synced_into_a_version(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo
) -> None:
    """The author is the signed-in admin, the committer the API, and one file changed,
    byte for byte what the forms wrote, never trimmed. Proposing never deploys or
    promotes."""
    base = await _base(client, repo)
    before = await outbox_count(session)
    written = _hr(repo)
    response = await client.post("/config/rbac/proposals", json=_body(base, {ATTRIBUTES: written}))
    assert response.status_code == 200, response.text
    result = ConfigProposalResult.model_validate(response.json())
    assert result.outcome is ConfigProposalOutcome.COMMITTED
    assert result.base_commit_sha == base
    assert result.commit_sha == repo.git("rev-parse", "refs/heads/main")
    assert result.version is not None
    assert (result.version.version, result.version.status) == (3, ConfigVersionStatus.VALIDATED)
    assert all(check.passed for check in result.checks)
    assert len(result.checks) == 4

    assert repo.git("log", "-1", "--format=%ae|%cn|%P", result.commit_sha) == (
        f"admin1@privatbank.example|knots-api|{base}"
    )
    assert f"KNOTS-Proposal: {result.id}" in repo.git("log", "-1", "--format=%B")
    changed = repo.git("diff-tree", "-r", "--name-only", "--no-commit-id", base, "HEAD")
    assert changed.splitlines() == [ATTRIBUTES]
    assert repo.git("cat-file", "-s", f"HEAD:{ATTRIBUTES}") == str(len(written.encode()))
    row = await session.scalar(select(db.ConfigVersion).where(db.ConfigVersion.version == 3))
    assert row is not None
    assert (row.author_id, row.commit_sha) == ("admin1", result.commit_sha)
    assert row.status is ConfigVersionStatus.VALIDATED
    assert row.deployed_by is None
    assert row.promoted_by is None

    events = await outbox_since(session, before)
    assert [e.event_type for e in events] == [AUDIT_CHANGE_PROPOSED, AUDIT_VERSIONS_SYNCED]
    proposed = events[0]
    assert proposed.actor_id == "admin1"
    assert proposed.payload["outcome"] == "committed"
    assert proposed.payload["commitSha"] == result.commit_sha
    assert proposed.payload["proposalId"] == str(result.id)
    assert proposed.payload["commitMessage"] == MESSAGE
    documents = proposed.payload["documents"]
    assert isinstance(documents, list)
    assert [d["path"] for d in documents if isinstance(d, dict)] == [ATTRIBUTES]
    assert "insider-risk" not in str(proposed.payload["documents"])
    assert await records_and_notes(session, events) == [
        (AUDIT_CHANGE_PROPOSED, 0, 1),
        (AUDIT_VERSIONS_SYNCED, 0, 1),
    ]


async def test_the_proposed_version_enters_the_normal_life_cycle(
    client: httpx.AsyncClient, caller: Caller, repo: Repo
) -> None:
    base = await _base(client, repo)
    response = await client.post(
        "/config/rbac/proposals", json=_body(base, {ATTRIBUTES: _hr(repo)})
    )
    result = ConfigProposalResult.model_validate(response.json())
    assert result.version is not None
    number = result.version.version
    deployed = await client.post(
        f"/config/rbac/versions/{number}/deploy-test",
        json={"commitSha": result.commit_sha, "justification": JUSTIFICATION},
    )
    assert deployed.status_code == 200, deployed.text
    gate = await client.get(f"/config/rbac/versions/{number}/promotion-gate")
    assert gate.status_code == 200, gate.text
    four_eyes = [c for c in gate.json()["checks"] if c["name"] == "four_eyes"]
    assert [c["passed"] for c in four_eyes] == [False]
    assert "own_commit" in str(four_eyes)


async def test_a_document_the_compiler_refuses_is_answered_with_its_path_and_never_written(
    client: httpx.AsyncClient, session: AsyncSession, repo: Repo
) -> None:
    base = await _base(client, repo)
    roles = _text(repo, ROLES).replace(
        "      platform.read: global\n",
        "      platform.read: global\n      ticket.read: global\n",
        1,
    )
    before = await outbox_count(session)
    response = await client.post("/config/rbac/proposals", json=_body(base, {ROLES: roles}))
    assert response.status_code == 200, response.text
    result = ConfigProposalResult.model_validate(response.json())
    assert result.outcome is ConfigProposalOutcome.REFUSED
    assert result.commit_sha is None
    assert result.sync is None
    assert result.version is None
    failures = [f for c in result.checks for f in c.failures]
    assert "roles.platform_admin.actions.ticket.read" in {f.path for f in failures}
    assert repo.git("rev-parse", "refs/heads/main") == base
    events = await outbox_since(session, before)
    assert [e.event_type for e in events] == [AUDIT_CHANGE_PROPOSED]
    assert events[0].payload["outcome"] == "refused"
    assert "commitSha" not in events[0].payload
    assert "roles.platform_admin.actions.ticket.read" in str(events[0].payload["failures"])
    assert await records_and_notes(session, events) == [(AUDIT_CHANGE_PROPOSED, 0, 1)]


async def test_a_document_the_access_suite_refuses_is_answered_with_its_cases(
    client: httpx.AsyncClient, repo: Repo
) -> None:
    base = await _base(client, repo)
    roles = _text(repo, ROLES)
    assert "      firewall_request: global" in roles
    without_gp009 = roles.replace(
        "      firewall_request: global", "      firewall_request: provenance"
    )
    response = await client.post("/config/rbac/proposals", json=_body(base, {ROLES: without_gp009}))
    result = ConfigProposalResult.model_validate(response.json())
    assert result.outcome is ConfigProposalOutcome.REFUSED
    [suite] = [c for c in result.checks if c.kind.value == "access_suite"]
    assert not suite.passed
    assert all(f.case_id is not None for f in suite.failures)
    assert repo.git("rev-parse", "refs/heads/main") == base


async def test_a_branch_that_moved_is_refused_with_its_head(
    client: httpx.AsyncClient, session: AsyncSession, repo: Repo
) -> None:
    base = await _base(client, repo)
    repo.edit("activation", "standingRolesMaxUnconfirmed: 30d", "standingRolesMaxUnconfirmed: 14d")
    head = repo.commit("a change in git meanwhile", email="admin2@privatbank.example")
    before = await outbox_count(session)
    response = await client.post(
        "/config/rbac/proposals", json=_body(base, {ATTRIBUTES: _hr(repo)})
    )
    assert response.status_code == 409, response.text
    details = response.json()["details"]
    assert (details["reason"], details["headCommitSha"]) == ("stale_base", head)
    assert repo.git("rev-parse", "refs/heads/main") == head
    assert await outbox_count(session) == before


async def test_unchanged_documents_are_refused(client: httpx.AsyncClient, repo: Repo) -> None:
    base = await _base(client, repo)
    response = await client.post(
        "/config/rbac/proposals", json=_body(base, {ATTRIBUTES: _text(repo, ATTRIBUTES)})
    )
    assert response.status_code == 409, response.text
    assert response.json()["details"]["reason"] == "no_change"
    assert repo.git("rev-parse", "refs/heads/main") == base


@pytest.mark.parametrize(
    "path",
    [
        "config/rbac/other.yaml",
        "config/rbac/tests/four-eyes.yaml",
        "flows/triage/flow.yaml",
        "connectors/defender-xdr/definition.yaml",
        "config/rbac/../../flows/x.yaml",
    ],
)
async def test_only_the_domains_documents_can_be_proposed(
    client: httpx.AsyncClient, session: AsyncSession, repo: Repo, path: str
) -> None:
    base = await _base(client, repo)
    before = await outbox_count(session)
    response = await client.post("/config/rbac/proposals", json=_body(base, {path: "x: 1\n"}))
    assert response.status_code == 422, response.text
    assert repo.git("rev-parse", "refs/heads/main") == base
    assert await outbox_count(session) == before


@pytest.mark.parametrize("person", ["lmeier", "pfrei", "sbrunner", "aweber"])
async def test_only_who_may_author_configuration_proposes(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo, person: str
) -> None:
    base = await _base(client, repo)
    caller.use(person)
    before = await outbox_count(session)
    response = await client.post(
        "/config/rbac/proposals", json=_body(base, {ATTRIBUTES: _hr(repo)})
    )
    assert response.status_code == 403, response.text
    assert repo.git("rev-parse", "refs/heads/main") == base
    assert await outbox_count(session) == before


async def test_proposals_are_rate_limited(
    session: AsyncSession,
    repo: Repo,
    app: FastAPI,
) -> None:
    setattr(app.state, LIMITER_KEY, RateLimiter(limits={PROPOSE: 1}))
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test/api/v1") as client:
        base = await _base(client, repo)
        refused = _body(base, {ROLES: "schemaVersion: 1\n"})
        first = await client.post("/config/rbac/proposals", json=refused)
        assert first.status_code == 200, first.text
        second = await client.post("/config/rbac/proposals", json=refused)
        assert second.status_code == 429, second.text


class MergeRequestWriter:
    """A writer that opens a merge request (the GitLab shape) instead of moving the branch."""

    def __init__(self) -> None:
        self.calls: list[str] = []

    def write(self, **kwargs: object) -> Written:
        self.calls.append(str(kwargs["author_email"]))
        return Written(commit_sha="a" * 40, merge_request_iid=12)


async def test_a_merge_request_is_registered_only_when_merged_and_synced(
    session: AsyncSession, repo: Repo, app: FastAPI
) -> None:
    fake = MergeRequestWriter()

    def make(flows: FlowApiSettings) -> MergeRequestWriter:
        return fake

    setattr(app.state, STATE_KEY, EditorOn(make))
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test/api/v1") as client:
        base = await _base(client, repo)
        before = await outbox_count(session)
        response = await client.post(
            "/config/rbac/proposals", json=_body(base, {ATTRIBUTES: _hr(repo)})
        )
    assert response.status_code == 200, response.text
    result = ConfigProposalResult.model_validate(response.json())
    assert (result.outcome, result.merge_request_iid) == (ConfigProposalOutcome.MERGE_REQUEST, 12)
    assert result.sync is None
    assert result.version is None
    assert fake.calls == ["admin1@privatbank.example"]
    events = await outbox_since(session, before)
    assert [e.event_type for e in events] == [AUDIT_CHANGE_PROPOSED]
    assert repo.git("rev-parse", "refs/heads/main") == base
