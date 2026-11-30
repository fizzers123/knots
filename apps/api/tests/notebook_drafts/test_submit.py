"""Submitting a draft: its saved files become one commit of the person, NB-015's real sync
registers the version, and the person's second submit deploys it to TEST through
``NotebookDeploy``. From there the gate of section 5 runs unchanged, with and without
Claude's edits: the person who submitted is the author, four-eyes is the same.

Every step after the submit is driven with NB-015's helpers (``notebooks/helpers.py``):
the worker's results as the worker writes them, the deploy, gate and promotion routes."""

from pathlib import Path

import httpx
import pytest
from notebooks.conftest import (
    JUSTIFICATION,
    Caller,
    Repo,
    outbox_count,
    outbox_since,
    records_and_notes,
)
from notebooks.content import DET, INTAKE, SILVER, intake, notebook, silver
from notebooks.helpers import (
    complete_shadow,
    detail,
    flow_passed,
    mark_tested,
    pass_scenarios,
    pass_tests,
    promote,
    registered,
    sync,
    to_prod,
    to_test,
)
from notebooks.helpers import nb as notebook_url
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_connector_sdk.content.layout import file_of

from .drafts import (
    NOTEBOOK_PATH,
    Json,
    blob,
    branches,
    checkout_main,
    current,
    folder,
    git,
    main_head,
    only_version,
    open_draft,
    reason,
    save,
    submit,
)

Gate = tuple[bool, list[tuple[str, bool, str | None, bool]]]


async def _gate(client: httpx.AsyncClient, caller: Caller, person: str, number: int) -> Gate:
    caller.use(person)
    response = await client.get(f"{notebook_url(INTAKE)}/versions/{number}/promotion-gate")
    assert response.status_code == 200, response.text
    gate = response.json()
    checks = [(c["name"], c["passed"], c.get("refusal"), c["waived"]) for c in gate["checks"]]
    return gate["allowed"], checks


async def _first_in_prod(client: httpx.AsyncClient, session: AsyncSession, caller: Caller) -> int:
    """The shipped intake notebook synced and promoted the usual way (admin1, admin2)."""
    [number] = registered(await sync(client), INTAKE)
    return await to_prod(client, session, caller, INTAKE, number=number)


def _changed_intake(markdown: str) -> bytes:
    return notebook(intake(), markdown=markdown)


@pytest.mark.parametrize("assisted", [False, True], ids=["unassisted", "claude-assisted"])
async def test_a_submitted_draft_goes_through_the_unchanged_gate(
    client: httpx.AsyncClient,
    session: AsyncSession,
    caller: Caller,
    repo: Repo,
    drafts_dir: Path,
    legacy: list[str],
    assisted: bool,
) -> None:
    """The first submit makes one commit of the person on main and runs the real sync; nothing
    is deployed, and the submitted draft is frozen. A draft never deploys by itself: a second
    submit before the worker's test passed meets the deploy route's own refusal, and once the
    test passed the version stays validated until the next submit deploys it and closes the
    draft. From TEST on, the gate of section 5 applies unchanged, and the same change committed
    straight to the content branch meets the same gate."""
    first = await _first_in_prod(client, session, caller)
    caller.use("admin1")
    view = await open_draft(client, INTAKE)
    save(drafts_dir, view, file_of(INTAKE), _changed_intake("# Narrower paging\n"))
    shown = await current(client, INTAKE, "admin1")
    assert shown["changedPaths"] == [NOTEBOOK_PATH]
    base = main_head(repo)
    before = await outbox_count(session)

    response = await submit(client, INTAKE, shown, assisted=assisted)
    assert response.status_code == 200, response.text
    submitted: Json = response.json()
    head = main_head(repo)
    assert submitted["state"] == "submitted"
    assert submitted["headCommitSha"] == head
    assert submitted["workspace"] is None
    assert submitted["changedPaths"] == [NOTEBOOK_PATH]
    assert submitted["assistedBy"] == (["claude"] if assisted else [])
    notebook_id, number, commit = only_version(submitted)
    assert (notebook_id, commit, number) == (f"detection/{INTAKE}", head, first + 1)
    assert git(repo, "rev-parse", f"{head}^") == base
    assert git(repo, "log", "-1", "--format=%ae|%ce", head) == (
        "admin1@privatbank.example|admin1@privatbank.example"
    )
    trailers = git(repo, "log", "-1", "--format=%(trailers:only)", head)
    assert f"Knots-Draft: {view['branch']}" in trailers
    assert ("Assisted-by: Claude" in trailers) is assisted
    assert blob(repo, head, NOTEBOOK_PATH) == _changed_intake("# Narrower paging\n")
    assert not folder(drafts_dir, view).exists()
    events = await outbox_since(session, before)
    assert [e.event_type for e in events] == [
        "notebook.versions_synced",
        "notebook.draft_submitted",
    ]
    assert events[1].payload["justification"] == JUSTIFICATION
    assert events[1].payload["commitSha"] == head
    assert await records_and_notes(session, events) == [
        ("notebook.versions_synced", 0, 1),
        ("notebook.draft_submitted", 0, 1),
    ]
    version = await detail(client, INTAKE, number)
    assert (version["status"], version["author"]) == ("validated", "admin1")
    assert version.get("deployedBy") is None

    early = await submit(client, INTAKE, submitted)
    assert (early.status_code, reason(early)) == (409, "test_insufficient")
    await pass_tests(session, INTAKE, number, caller.now)
    assert (await detail(client, INTAKE, number))["status"] == "validated"
    before = await outbox_count(session)
    deployed = await submit(client, INTAKE, submitted)
    assert deployed.status_code == 200, deployed.text
    assert deployed.json()["state"] == "in_test"
    assert branches(repo) == []
    version = await detail(client, INTAKE, number)
    assert (version["status"], version["deployedBy"], version["justification"]) == (
        "in_test",
        "admin1",
        JUSTIFICATION,
    )
    events = await outbox_since(session, before)
    assert [e.event_type for e in events] == ["notebook.deployed_to_test"]

    await pass_scenarios(session, INTAKE, number, caller.now)
    await pass_tests(session, INTAKE, number, caller.now)
    shadow = await complete_shadow(session, INTAKE, number, caller.now)
    drafted = (
        await _gate(client, caller, "admin2", number),
        await _gate(client, caller, "admin1", number),
    )
    assert drafted[0][0] is True
    assert drafted[1][0] is False
    assert ("four_eyes", False, "own_commit", False) in drafted[1][1]
    caller.use("admin1")
    own = await promote(client, INTAKE, number, shadow)
    assert own.status_code == 403
    assert reason(own) == "own_commit"
    caller.use("admin2")
    promoted = await promote(client, INTAKE, number, shadow)
    assert promoted.status_code == 200, promoted.text
    assert promoted.json()["status"] == "in_prod"

    checkout_main(repo)
    repo.write(NOTEBOOK_PATH, _changed_intake("# Narrower paging, again\n"))
    repo.commit("intake: paging", email="admin1@privatbank.example")
    caller.use("admin1")
    [direct] = registered(await sync(client), INTAKE)
    await to_test(client, session, caller, INTAKE, number=direct)
    await pass_scenarios(session, INTAKE, direct, caller.now)
    await complete_shadow(session, INTAKE, direct, caller.now)
    committed = (
        await _gate(client, caller, "admin2", direct),
        await _gate(client, caller, "admin1", direct),
    )
    assert committed == drafted


async def test_a_flow_kind_draft_goes_to_test_the_same_way(
    client: httpx.AsyncClient,
    session: AsyncSession,
    caller: Caller,
    repo: Repo,
    drafts_dir: Path,
) -> None:
    await sync(client)
    view = await open_draft(client, SILVER)
    save(drafts_dir, view, file_of(SILVER), notebook(silver(), markdown="# Signals\n"))
    response = await submit(client, SILVER, await current(client, SILVER, "admin1"))
    assert response.status_code == 200, response.text
    submitted = response.json()
    [ref] = submitted["versions"]
    number = ref["version"]
    assert (await detail(client, SILVER, number))["status"] == "draft"
    early = await submit(client, SILVER, submitted)
    assert early.status_code == 409
    await mark_tested(session, SILVER, number, caller.now)
    deployed = await submit(client, SILVER, submitted)
    assert deployed.status_code == 200, deployed.text
    version = await detail(client, SILVER, number)
    assert (version["status"], version["author"], version["deployedBy"]) == (
        "in_test",
        "admin1",
        "admin1",
    )
    await flow_passed(session, SILVER, number, caller.now)
    caller.use("admin1")
    own = await client.get(f"{notebook_url(SILVER)}/versions/{number}/promotion-gate")
    four_eyes = [c for c in own.json()["checks"] if c["name"] == "four_eyes"]
    assert [(c["passed"], c["refusal"]) for c in four_eyes] == [(False, "own_commit")]


async def test_submitting_for_a_notebook_the_draft_did_not_change(
    client: httpx.AsyncClient,
    session: AsyncSession,
    caller: Caller,
    drafts_dir: Path,
    legacy: list[str],
) -> None:
    """The draft changed the intake notebook, not the Silver one."""
    await sync(client)
    view = await open_draft(client, INTAKE)
    save(drafts_dir, view, file_of(INTAKE), _changed_intake("# Changed\n"))
    submitted = (await submit(client, INTAKE, await current(client, INTAKE, "admin1"))).json()
    response = await submit(client, SILVER, submitted)
    assert (response.status_code, reason(response)) == (409, "notebook_unchanged")
    reopened = await client.post(f"{notebook_url(INTAKE)}/draft")
    assert (reopened.status_code, reason(reopened)) == (409, "draft_submitted")


async def test_discarding_a_submitted_draft_keeps_its_commit_and_versions(
    client: httpx.AsyncClient,
    session: AsyncSession,
    caller: Caller,
    repo: Repo,
    drafts_dir: Path,
    legacy: list[str],
) -> None:
    await sync(client)
    view = await open_draft(client, INTAKE)
    save(drafts_dir, view, file_of(INTAKE), _changed_intake("# Changed\n"))
    submitted = (await submit(client, INTAKE, await current(client, INTAKE, "admin1"))).json()
    head = main_head(repo)
    response = await client.post(
        f"{notebook_url(INTAKE)}/draft/discard",
        json={
            "headCommitSha": submitted["headCommitSha"],
            "contentSha256": submitted["contentSha256"],
        },
    )
    assert response.status_code == 200, response.text
    assert response.json()["state"] == "discarded"
    assert branches(repo) == []
    assert main_head(repo) == head
    _, number, _ = only_version(submitted)
    assert (await detail(client, INTAKE, number))["commitSha"] == head
    fresh = await open_draft(client, INTAKE)
    assert fresh["headCommitSha"] == head
    assert fresh["state"] == "open"
    assert fresh["workspace"] == f"admin1/detection-{caller.now.date().isoformat()}/{DET}"
