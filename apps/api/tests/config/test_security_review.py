"""Fixes of the security review of configuration as content (CF-T1, CF-T3, CF-T4, C1, G5),
through the API: each test is named for its mitigation."""

import os
import pwd
import subprocess

import httpx
import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.config import activation, cli
from vibesoar_api.kernel.principal import Principal
from vibesoar_contracts.config import ConfigDomainId, ConfigVersionStatus
from vibesoar_contracts.enums import Classification, Role
from vibesoar_policy.config import impact as pure_impact

from .conftest import Caller, Repo, outbox_since
from .helpers import (
    HR_AFTER,
    HR_BEFORE,
    PINNED_STATS_SUITE,
    STATS_GONE,
    STATS_LINE,
    approve_owner,
    complete_shadow,
    deploy,
    promote,
    row,
    sync,
    version,
)


def _dated_git(repo: Repo, args: list[str], *, email: str, when: str) -> None:
    """``git`` with fixed author and committer dates (``Repo.commit`` takes the clock)."""
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(repo.path),
        "GIT_AUTHOR_NAME": "author",
        "GIT_AUTHOR_EMAIL": email,
        "GIT_COMMITTER_NAME": "author",
        "GIT_COMMITTER_EMAIL": email,
        "GIT_AUTHOR_DATE": when,
        "GIT_COMMITTER_DATE": when,
        "GIT_CONFIG_NOSYSTEM": "1",
    }
    subprocess.run(  # noqa: S603 - fixed argv
        ["git", "-C", str(repo.path), *args],  # noqa: S607 - git from PATH in a test repository
        capture_output=True,
        env=env,
        check=True,
    )


def _dated_commit(repo: Repo, message: str, *, email: str, when: str) -> str:
    _dated_git(repo, ["add", "-A"], email=email, when=when)
    _dated_git(repo, ["commit", "-q", "--allow-empty", "-m", message], email=email, when=when)
    return repo.git("rev-parse", "HEAD")


def _number(registered: dict[str, object]) -> int:
    assert registered["status"] == "validated", registered
    number = registered["version"]
    assert isinstance(number, int)
    return number


async def _to_prod(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, number: int
) -> None:
    caller.use("admin1")
    assert (await deploy(client, number)).status_code == 200
    shadow = await complete_shadow(session, number, caller.now)
    caller.use("admin2")
    response = await promote(client, number, [shadow])
    assert response.status_code == 200, response.text


async def test_a_side_branch_author_merged_after_prod_is_a_contributor(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo
) -> None:
    """F2, contributors by ancestry: admin3's side branch is dated before the PROD commit
    and merged after it: a date-ordered log puts it before PROD, ancestry does not. admin3
    contributed to the merged version and is refused by four-eyes."""
    repo.baseline()
    admin1, admin3 = "admin1@privatbank.example", "admin3@privatbank.example"
    _dated_commit(repo, "baseline", email=admin1, when="2026-10-01T09:00:00Z")
    repo.git("checkout", "-q", "-b", "side")
    repo.edit("attributes", HR_BEFORE, HR_AFTER)
    _dated_commit(repo, "side: HR for insider risk", email=admin3, when="2026-10-02T09:00:00Z")
    repo.git("checkout", "-q", "main")
    repo.edit("roles", STATS_LINE, STATS_GONE)
    _dated_commit(repo, "narrow source stats", email=admin1, when="2026-10-03T09:00:00Z")
    caller.use("admin1")
    registered = (await sync(client))[-1]
    await _to_prod(client, session, caller, _number(registered))

    _dated_git(
        repo,
        ["merge", "-q", "--no-ff", "-m", "merge side", "side"],
        email=admin1,
        when="2026-10-04T09:00:00Z",
    )
    merged = repo.git("rev-parse", "HEAD")
    by_commit = {str(r["commitSha"]): r for r in await sync(client)}
    number = _number(by_commit[merged])
    current = await row(session, number)
    assert current.author_id == "admin1"
    assert "admin3" in current.contributor_ids
    assert (await deploy(client, number)).status_code == 200
    shadow = await complete_shadow(session, number, caller.now)
    caller.use("admin3")
    response = await promote(client, number, [shadow])
    assert response.status_code == 403, response.text
    assert response.json()["details"]["reason"] == "own_contribution"


async def test_an_owner_approver_never_promotes_what_they_approved(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo
) -> None:
    """F3, an owner approver who is also a platform admin: sbrunner, eligible as
    ``approver`` of the owner team and as ``platform_admin``, approves demo v2 as owner and
    then tries to promote it as admin."""
    repo.baseline()
    repo.edit("attributes", HR_BEFORE, HR_AFTER)
    repo.commit("RBAC v2: HR need-to-know for insider risk (C14)")
    caller.use("admin1")
    [registered] = await sync(client)
    number = _number(registered)
    assert (await deploy(client, number)).status_code == 200
    caller.use("sbrunner")
    assert (await approve_owner(client, number)).status_code == 200
    shadow = await complete_shadow(session, number, caller.now)
    caller.principal = Principal(
        user_id="sbrunner",
        display_name="Sbrunner",
        roles=frozenset({Role.PLATFORM_ADMIN, Role.EMPLOYEE}),
        group_ids=frozenset({"ciso-office"}),
        max_classification=Classification.CONFIDENTIAL,
    )
    response = await promote(client, number, [shadow])
    assert response.status_code == 403, response.text
    assert response.json()["details"]["reason"] == "own_contribution"
    caller.use("admin2")
    response = await promote(client, number, [shadow])
    assert response.status_code == 200, response.text


async def test_a_case_added_by_a_later_promotion_cannot_be_removed(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo
) -> None:
    """F4, the suite comparison is against the PROD of today: v2 adds a pinned case, v3
    (synced while PROD was still the baseline) removes it. v2 is promoted first: v3's run
    compared with the old PROD no longer counts as 'nothing removed', the gate compares
    with today's PROD."""
    repo.baseline()
    repo.edit("roles", STATS_LINE, STATS_GONE)
    repo.write("config/rbac/tests/soc-lead-stats.yaml", PINNED_STATS_SUITE)
    repo.commit("v2: source statistics for platform admins only, pinned")
    repo.remove("config/rbac/tests/soc-lead-stats.yaml")
    repo.commit("v3: the pinned case is gone")
    caller.use("admin1")
    v2, v3 = (_number(r) for r in await sync(client))
    await _to_prod(client, session, caller, v2)

    caller.use("admin1")
    assert (await deploy(client, v3)).status_code == 200
    shadow = await complete_shadow(session, v3, caller.now)
    caller.use("admin2")
    gate = await client.get(f"/config/rbac/versions/{v3}/promotion-gate")
    assert gate.status_code == 200, gate.text
    [suite] = [c for c in gate.json()["checks"] if c["name"] == "access_suite"]
    assert suite["refusal"] == "access_case_removed"
    response = await promote(client, v3, [shadow])
    assert response.status_code == 409, response.text
    assert response.json()["details"]["reason"] == "access_case_removed"
    detail = await version(client, v3)
    current = detail["version"]
    assert isinstance(current, dict)
    rerun = await client.post(
        f"/config/rbac/versions/{v3}/access-test-runs",
        json={"compiledSha256": current["compiledSha256"]},
    )
    assert rerun.status_code == 202, rerun.text
    assert "soc-lead-no-source-stats" in rerun.json()["removedCaseIds"]
    response = await promote(client, v3, [shadow])
    assert response.status_code == 409, response.text
    assert response.json()["details"]["reason"] == "access_case_removed"


async def test_a_deeply_nested_document_is_invalid_and_the_next_sync_works(
    client: httpx.AsyncClient, caller: Caller, repo: Repo
) -> None:
    """F7, a deeply nested document: 5000 levels used to raise ``RecursionError``: a 500
    that rolled the sync back, so every later sync (an emergency narrowing too) failed on
    the same commit."""
    repo.baseline()
    repo.commit("baseline")
    roles = (repo.path / "config/rbac/roles.yaml").read_bytes()
    deep = b"[" * 5000 + b"]" * 5000
    repo.write("config/rbac/roles.yaml", roles + b"deep: " + deep + b"\n")
    repo.commit("deeply nested")
    caller.use("admin1")
    registered = (await sync(client))[-1]
    assert registered["status"] == "invalid"
    detail = await version(client, int(str(registered["version"])))
    checks = detail["checks"]
    assert isinstance(checks, list)
    found: list[tuple[object, object]] = []
    for check in checks:
        assert isinstance(check, dict)
        failures = check["failures"]
        assert isinstance(failures, list)
        found += [(f["path"], f["reason"]) for f in failures if isinstance(f, dict)]
    assert ("roles.deep" + "[0]" * 31, "too_large") in found
    repo.write("config/rbac/roles.yaml", roles.replace(STATS_LINE.encode(), STATS_GONE.encode()))
    repo.commit("narrow source stats")
    [after] = await sync(client)
    assert after["status"] == ConfigVersionStatus.VALIDATED.value


async def test_a_report_that_cannot_list_every_gainer_refuses_the_deploy(
    client: httpx.AsyncClient,
    session: AsyncSession,
    caller: Caller,
    repo: Repo,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """F1, a report that cannot list every gainer. Fail closed: no report is stored and
    the version stays out of TEST."""
    repo.baseline()
    repo.edit("attributes", HR_BEFORE, HR_AFTER)
    repo.commit("RBAC v2: HR need-to-know for insider risk (C14)")
    caller.use("admin1")
    [registered] = await sync(client)
    number = _number(registered)
    monkeypatch.setattr(pure_impact, "MAX_PEOPLE", 0)
    response = await deploy(client, number)
    assert response.status_code == 409, response.text
    assert response.json()["details"]["reason"] == "impact_too_large"
    assert (await row(session, number)).status is ConfigVersionStatus.VALIDATED


async def test_break_glass_never_returns_past_a_blocked_restore(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo
) -> None:
    """F8, break-glass: v2 replaced the baseline with ``restorePrevious: blocked`` (a security fix):
    break-glass refuses the baseline as the rollback does."""
    repo.baseline()
    repo.edit("roles", STATS_LINE, STATS_GONE)
    repo.commit("narrow source stats: a security fix")
    caller.use("admin1")
    number = _number((await sync(client))[-1])
    assert (await deploy(client, number)).status_code == 200
    shadow = await complete_shadow(session, number, caller.now)
    caller.use("admin2")
    response = await promote(client, number, [shadow], restorePrevious="blocked")
    assert response.status_code == 200, response.text
    with pytest.raises(activation.ActivationError) as refused:
        await activation.break_glass(
            session,
            domain=ConfigDomainId.RBAC,
            number=1,
            reason="IdP outage",
            operator="os:operator",
            now=caller.now,
        )
    assert refused.value.reason == "restore_blocked"
    assert (await row(session, number)).status is ConfigVersionStatus.IN_PROD


def test_the_break_glass_operator_is_the_account_of_the_process(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """``LOGNAME`` and ``USER`` are the caller's to set; the uid's account is not."""
    real = cli.operator()
    for name in ("LOGNAME", "USER", "LNAME", "USERNAME"):
        monkeypatch.setenv(name, "admin2")
    assert cli.operator() == real
    assert real == "os:" + pwd.getpwuid(os.getuid()).pw_name.lower()[:60]


async def test_a_break_glass_record_names_the_version_in_force(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo
) -> None:
    """G10 (CF-040): the CLI runs outside a request, where nothing binds the version, so
    the record names the version PROD ran when the operator acted."""
    repo.baseline()
    repo.edit("roles", STATS_LINE, STATS_GONE)
    repo.commit("narrow source stats")
    caller.use("admin1")
    number = _number((await sync(client))[-1])
    assert (await deploy(client, number)).status_code == 200
    shadow = await complete_shadow(session, number, caller.now)
    caller.use("admin2")
    assert (await promote(client, number, [shadow])).status_code == 200
    await activation.break_glass(
        session,
        domain=ConfigDomainId.RBAC,
        number=1,
        reason="IdP outage",
        operator="os:operator",
        now=caller.now,
    )
    [event] = [e for e in await outbox_since(session, 0) if e.event_type == "config.break_glass"]
    assert event.payload["policyVersion"] == f"rbac:{number}"
