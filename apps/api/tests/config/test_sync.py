"""Sync and validation, reads, diffs and the content repository (CF-020)."""

from datetime import timedelta
from pathlib import Path

import httpx
import pytest
from knots.repository import LocalGitRepository, RepositoryError
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.config import (
    ConfigDiff,
    ConfigDomain,
    ConfigDomainId,
    ConfigLoadStatus,
    ConfigProcessKind,
    ConfigVersionDetail,
    ConfigVersionStatus,
)
from vibesoar_db import models as db

from .conftest import Caller, Repo
from .helpers import HR_AFTER, HR_BEFORE, deploy, row, sync, to_prod, version


async def test_a_valid_commit_is_validated_with_four_passed_checks(
    client: httpx.AsyncClient, caller: Caller, repo: Repo
) -> None:
    """A second sync registers nothing new."""
    repo.baseline()
    repo.write("config/rbac/README.md", b"Not content.\n")
    repo.commit("v2")
    [registered] = await sync(client)
    assert registered["status"] == "validated"
    detail = ConfigVersionDetail.model_validate(await version(client, 2))
    assert [c.kind.value for c in detail.checks] == [
        "schema",
        "compile",
        "guardrails",
        "access_suite",
    ]
    assert all(c.passed for c in detail.checks)
    assert detail.compiled is not None
    paths = [d.path for d in detail.documents]
    assert "config/rbac/roles.yaml" in paths
    assert "config/rbac/tests/soc-firewall-read.yaml" in paths
    assert "config/rbac/README.md" not in paths
    runs = (await client.get("/config/rbac/versions/2/access-test-runs")).json()
    assert [(r["status"], r["casesFailed"]) for r in runs] == [("passed", 0)]
    assert runs[0]["guardrailDecisions"] > 100_000
    assert await sync(client) == []


async def test_a_document_that_breaks_a_guardrail_is_invalid_with_its_path(
    client: httpx.AsyncClient, repo: Repo
) -> None:
    repo.baseline()
    repo.edit("roles", "  platform_admin:\n", "  platform_admin:\n")
    target = repo.path / "config/rbac/roles.yaml"
    text = target.read_text()
    marker = "      platform.read: global\n"
    assert marker in text
    target.write_text(text.replace(marker, marker + "      ticket.read: global\n", 1))
    repo.commit("admin reads tickets")
    [registered] = await sync(client)
    assert registered["status"] == "invalid"
    detail = ConfigVersionDetail.model_validate(await version(client, 2))
    failed = [c for c in detail.checks if not c.passed]
    assert failed
    assert failed[0].kind.value == "compile"
    assert "roles.platform_admin.actions.ticket.read" in {f.path for f in failed[0].failures}
    assert detail.compiled is None


async def test_yaml_tricks_are_a_schema_failure(client: httpx.AsyncClient, repo: Repo) -> None:
    repo.baseline()
    repo.write("config/rbac/approvals.yaml", b"schemaVersion: 1\nroleSets: &a {x: [approver]}\n")
    repo.commit("an anchor")
    [registered] = await sync(client)
    assert registered["status"] == "invalid"
    detail = ConfigVersionDetail.model_validate(await version(client, 2))
    [schema] = detail.checks
    assert (schema.kind.value, schema.passed) == ("schema", False)
    assert all(f.path is not None and f.path.startswith("approvals") for f in schema.failures)


async def test_a_failing_access_case_is_invalid_with_its_case_id(
    client: httpx.AsyncClient, repo: Repo
) -> None:
    repo.baseline()
    repo.edit(
        "roles", "      firewall_request: global # GP-009", "      # firewall_request: global"
    )
    repo.commit("without GP-009 for requests")
    [registered] = await sync(client)
    assert registered["status"] == "invalid"
    detail = ConfigVersionDetail.model_validate(await version(client, 2))
    [suite] = [c for c in detail.checks if c.kind.value == "access_suite"]
    assert not suite.passed
    assert "l1-reads-any-fw-request" in {f.case_id for f in suite.failures}


async def test_removing_an_access_case_of_prod_is_refused(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo
) -> None:
    repo.baseline()
    await to_prod(client, session, caller, repo)
    caller.use("admin1")
    repo.remove("config/rbac/tests/soc-firewall-read.yaml")
    repo.commit("drop the GP-009 cases")
    [registered] = await sync(client)
    assert registered["status"] == "invalid"
    detail = ConfigVersionDetail.model_validate(await version(client, 3))
    [suite] = [c for c in detail.checks if c.kind.value == "access_suite"]
    removed = {f.case_id for f in suite.failures if f.reason == "access_case_removed"}
    assert "l1-reads-any-fw-request" in removed
    response = await deploy(client, 3)
    assert response.status_code == 409
    assert response.json()["details"]["reason"] == "not_validated"


async def test_commits_of_unmapped_authors_never_reach_prod(
    client: httpx.AsyncClient, session: AsyncSession, repo: Repo
) -> None:
    repo.baseline()
    repo.commit("from outside", email="mallory@elsewhere.example")
    assert await sync(client) == []
    repo.edit("attributes", HR_BEFORE, HR_AFTER)
    repo.commit("on top", email="admin1@privatbank.example")
    [registered] = await sync(client)
    assert registered["status"] == "invalid"
    detail = ConfigVersionDetail.model_validate(await version(client, 2))
    [check] = detail.checks
    assert [(f.path, f.reason) for f in check.failures] == [("commit.author", "unmapped_author")]


async def test_the_shipped_baseline_committed_first_is_version_1_itself(
    client: httpx.AsyncClient, repo: Repo
) -> None:
    """The demo commits the baseline to the repository (ADR 0017 section 4, step 4): it is
    version 1 in git, so the first change is version 2 and has a parent; a later return
    to the same files is a change like any other."""
    repo.baseline(suites=False)
    first = repo.commit("the shipped baseline")
    assert await sync(client) == []
    repo.baseline()
    repo.edit("attributes", HR_BEFORE, HR_AFTER)
    change = repo.commit("the access suite and C14")
    [registered] = await sync(client)
    assert (registered["version"], registered["commitSha"]) == (2, change)
    assert registered["status"] == "validated"
    diff = ConfigDiff.model_validate((await client.get("/config/rbac/versions/2/diff")).json())
    assert diff.against_version == 1
    assert [(d.path, d.direction.value) for d in diff.lines] == [
        ("attributes.needToKnow.hr.grantedToTeams", "wider")
    ]
    assert await sync(client) == []
    for path in sorted((repo.path / "config/rbac/tests").glob("*.yaml")):
        path.unlink()
    repo.edit("attributes", HR_AFTER, HR_BEFORE)
    back = repo.commit("back to the shipped files")
    [again] = await sync(client)
    assert (again["version"], again["commitSha"]) == (3, back)
    assert first not in {registered["commitSha"], again["commitSha"]}


async def test_readers_and_deny_by_default(
    client: httpx.AsyncClient, caller: Caller, repo: Repo
) -> None:
    for name, status in (
        ("admin1", 200),
        ("pfrei", 200),
        ("aweber", 200),
        ("sbrunner", 200),
        ("lmeier", 403),
        ("approver2", 403),
    ):
        caller.use(name)
        assert (await client.get("/config/rbac/versions")).status_code == status, name
    for name in ("pfrei", "aweber", "sbrunner"):
        caller.use(name)
        assert (await client.post("/config/rbac/sync")).status_code == 403, name


async def test_versions_page_newest_first(
    client: httpx.AsyncClient, caller: Caller, repo: Repo
) -> None:
    repo.baseline()
    repo.commit("v2")
    repo.edit("attributes", HR_BEFORE, HR_AFTER)
    repo.commit("v3")
    await sync(client)
    page = (await client.get("/config/rbac/versions", params={"limit": 2})).json()
    assert [v["version"] for v in page["items"]] == [3, 2]
    rest = (await client.get("/config/rbac/versions", params={"cursor": page["nextCursor"]})).json()
    assert [v["version"] for v in rest["items"]] == [1]
    assert rest["nextCursor"] is None
    bad = await client.get("/config/rbac/versions", params={"cursor": "nonsense"})
    assert bad.status_code == 422


async def test_the_diff_is_structural_and_textual(client: httpx.AsyncClient, repo: Repo) -> None:
    repo.baseline()
    repo.edit("attributes", HR_BEFORE, HR_AFTER)
    repo.commit("v2")
    await sync(client)
    diff = ConfigDiff.model_validate((await client.get("/config/rbac/versions/2/diff")).json())
    assert (diff.version, diff.against_version) == (2, 1)
    assert [(d.path, d.direction.value) for d in diff.lines] == [
        ("attributes.needToKnow.hr.grantedToTeams", "wider")
    ]
    attributes = [t for t in diff.text if t.path == "config/rbac/attributes.yaml"]
    assert attributes
    assert "+    grantedToTeams: [insider-risk]" in attributes[0].unified_diff
    same = await client.get("/config/rbac/versions/2/diff", params={"against": "2"})
    assert same.status_code == 409


async def test_domains_show_prod_test_and_the_processes(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo
) -> None:
    """Deploying another version puts the one in TEST back and ends its evaluation."""
    repo.baseline()
    repo.commit("v2")
    await sync(client)
    assert (await deploy(client, 2)).status_code == 200
    v1 = await row(session, 1)
    for instance, seen in (("api:a:1", 3), ("worker:b:1", 5), ("api:old:1", 600)):
        session.add(
            db.ConfigLoad(
                process_instance=instance,
                process_kind=ConfigProcessKind.API,
                domain=v1.domain,
                version_id=v1.id,
                status=ConfigLoadStatus.LOADED,
                loaded_at=caller.now - timedelta(seconds=seen + 10),
                last_seen_at=caller.now - timedelta(seconds=seen),
            )
        )
    await session.flush()
    [domain] = [
        d
        for d in (
            ConfigDomain.model_validate(d) for d in (await client.get("/config/domains")).json()
        )
        if d.domain is ConfigDomainId.RBAC
    ]
    assert domain.prod is not None
    assert domain.prod.version == 1
    assert domain.test is not None
    assert (domain.test.version, domain.test.status) == (2, ConfigVersionStatus.IN_TEST)
    assert (domain.processes, domain.loaded_by) == (2, 2)
    assert len(domain.loads) == 3
    shadows = (await client.get("/config/rbac/versions/2/shadow-evaluation")).json()
    assert [(s["status"], s["prodVersion"]) for s in shadows] == [("running", 1)]
    repo.edit("attributes", HR_BEFORE, HR_AFTER)
    repo.commit("v3")
    await sync(client)
    assert (await deploy(client, 3)).status_code == 200
    assert (await row(session, 2)).status is ConfigVersionStatus.VALIDATED
    shadows = (await client.get("/config/rbac/versions/2/shadow-evaluation")).json()
    assert [s["status"] for s in shadows] == ["aborted"]
    evaluations = await session.scalars(select(db.ConfigShadowEvaluation))
    assert sorted(e.status.value for e in evaluations) == ["aborted", "running"]


def test_the_content_repository_reads_paths_at_a_commit(repo: Repo, tmp_path: Path) -> None:
    repo.baseline()
    commit = repo.commit("v2")
    content = LocalGitRepository(repo.path)
    paths = content.list_paths(commit, "config/rbac")
    assert "config/rbac/roles.yaml" in paths
    assert "config/rbac/tests/soc-firewall-read.yaml" in paths
    assert content.read_path(commit, "config/rbac/roles.yaml").startswith(b"#")
    assert [c.sha for c in content.path_commits("config/rbac")] == [commit]
    for bad in ("../etc/passwd", "config/../x.yaml", "/abs.yaml", "Config/x.yaml", "config"):
        with pytest.raises(RepositoryError):
            content.read_path(commit, bad)
    a_folder = "config/rbac/tests"
    with pytest.raises(RepositoryError):
        content.read_path(commit, a_folder)
    with pytest.raises(RepositoryError):
        content.read_path("not-a-commit", "config/rbac/roles.yaml")
